"""Real-time host OS telemetry collector for CipherGuard AI Threat Radar.

Collects live running processes and network socket states directly from the
host operating system using standard OS utilities (ps, lsof) without any
simulated or fabricated entries.
"""

from datetime import datetime, timezone
import hashlib
import os
import platform
import socket
import subprocess
from typing import List, Dict, Any


SUSPICIOUS_PROC_KEYWORDS = (
    "encrypt", "cipher", "locker", "crypt", "vssadmin", "wbadmin",
    "bcdedit", "ncat", "netcat", "nmap", "hydra", "masscan", "ransom",
)

ELEVATED_SCRIPT_PROCS = ("python", "python3", "bash", "sh", "zsh", "curl", "wget", "osascript", "ruby", "perl", "node")


def _stable_angle(seed_str: str) -> int:
    digest = hashlib.sha256(seed_str.encode("utf-8")).digest()
    return int.from_bytes(digest[:2], "big") % 360


def collect_live_host_radar_signals(max_items: int = 18) -> List[Dict[str, Any]]:
    hostname = socket.gethostname()
    os_name = platform.system()
    now_iso = datetime.now(timezone.utc).isoformat()
    signals: List[Dict[str, Any]] = []

    # 1. Real running processes sorted by CPU usage
    try:
        out = subprocess.check_output(
            ["ps", "-Ao", "pid,pcpu,pmem,comm"],
            text=True,
            timeout=3,
            stderr=subprocess.DEVNULL,
        )
        lines = [ln.strip() for ln in out.splitlines()[1:] if ln.strip()]
        parsed = []
        for ln in lines:
            parts = ln.split(None, 3)
            if len(parts) < 4:
                continue
            try:
                pid = int(parts[0])
                cpu = float(parts[1])
                mem = float(parts[2])
            except ValueError:
                continue
            comm = os.path.basename(parts[3].strip())
            if not comm:
                continue
            parsed.append((pid, cpu, mem, comm))

        # Sort highest CPU first, then memory
        parsed.sort(key=lambda x: (x[1], x[2]), reverse=True)

        seen_names = set()
        for pid, cpu, mem, comm in parsed:
            if comm in seen_names and cpu < 1.0:
                continue
            seen_names.add(comm)

            low_comm = comm.lower()
            risk_score = 12.0 + min(45.0, cpu * 0.9) + min(15.0, mem * 1.2)
            severity = "Safe"
            mitre = "Live Process Telemetry"
            confidence = 96.0

            if any(k in low_comm for k in SUSPICIOUS_PROC_KEYWORDS):
                risk_score = max(risk_score, 82.0)
                severity = "Critical"
                mitre = "T1486 / T1490 - Suspicious Binary Name"
            elif cpu >= 50.0:
                risk_score = max(risk_score, 68.0)
                severity = "High"
                mitre = "T1496 - High CPU Resource Utilization"
            elif any(low_comm == p or low_comm.startswith(p) for p in ELEVATED_SCRIPT_PROCS) and cpu >= 5.0:
                risk_score = max(risk_score, 44.0)
                severity = "Medium"
                mitre = "T1059 - Command & Scripting Interpreter"
            elif cpu >= 15.0:
                risk_score = max(risk_score, 28.0)
                severity = "Low"

            risk_score = round(min(99.0, risk_score), 1)
            distance = round(max(0.16, min(0.90, 1.0 - (risk_score / 110.0))), 2)

            signals.append({
                "id": f"proc-{pid}",
                "title": f"PID {pid}: {comm} (CPU {cpu:.1f}%, MEM {mem:.1f}%)",
                "severity": severity,
                "risk_score": risk_score,
                "confidence": confidence,
                "endpoint": f"{hostname} ({os_name})",
                "process_name": comm,
                "mitre_technique": mitre,
                "source_type": "live_os_process",
                "is_demo": False,
                "angle": _stable_angle(f"{pid}:{comm}"),
                "distance": distance,
                "detected_at": now_iso,
            })
            if len(signals) >= max_items - 4:
                break
    except Exception:
        pass

    # 2. Real active listening TCP sockets via lsof
    try:
        lsof_out = subprocess.check_output(
            ["lsof", "-iTCP", "-sTCP:LISTEN", "-P", "-n"],
            text=True,
            timeout=3,
            stderr=subprocess.DEVNULL,
        )
        seen_ports = set()
        for ln in lsof_out.splitlines()[1:]:
            parts = ln.split()
            if len(parts) < 9:
                continue
            comm = parts[0]
            pid = parts[1]
            addr = parts[8]
            if addr in seen_ports:
                continue
            seen_ports.add(addr)
            is_public = addr.startswith("*:") or addr.startswith("0.0.0.0:")
            risk_score = 32.0 if is_public else 14.0
            severity = "Low" if is_public else "Safe"
            signals.append({
                "id": f"net-{pid}-{addr}",
                "title": f"Listening Socket: {comm} on {addr}",
                "severity": severity,
                "risk_score": risk_score,
                "confidence": 98.0,
                "endpoint": f"{hostname} ({os_name})",
                "process_name": comm,
                "mitre_technique": "Live Network Socket",
                "source_type": "live_os_network",
                "is_demo": False,
                "angle": _stable_angle(f"net:{addr}"),
                "distance": round(max(0.16, min(0.90, 1.0 - (risk_score / 110.0))), 2),
                "detected_at": now_iso,
            })
            if len(signals) >= max_items:
                break
    except Exception:
        pass

    # 3. Real recently modified files check (~/Downloads, ~/Desktop, /tmp) — read-only entropy check
    files_checked = 0
    try:
        from ml.file_analyzer import shannon_entropy
        watch_dirs = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Desktop"),
            "/tmp",
        ]
        recent_files = []
        for wd in watch_dirs:
            if not os.path.isdir(wd):
                continue
            try:
                for entry in os.scandir(wd):
                    if entry.is_file(follow_symlinks=False):
                        try:
                            st = entry.stat(follow_symlinks=False)
                            if st.st_size > 0 and st.st_size <= 5 * 1024 * 1024:
                                recent_files.append((st.st_mtime, entry.path, entry.name, st.st_size))
                        except OSError:
                            continue
            except OSError:
                continue

        recent_files.sort(reverse=True)
        for mtime, fpath, fname, fsize in recent_files[:6]:
            files_checked += 1
            try:
                with open(fpath, "rb") as fh:
                    sample = fh.read(65536)
                ent = shannon_entropy(sample)
            except OSError:
                continue
            ext = os.path.splitext(fname)[1].lower()
            is_susp_ext = ext in (".locked", ".enc", ".crypt", ".encrypted", ".ryk", ".lockbit")
            if is_susp_ext or ent >= 7.6:
                risk_score = 78.0 if is_susp_ext else 48.0
                sev = "High" if is_susp_ext else "Medium"
                signals.append({
                    "id": f"file-{abs(hash(fpath)) % 100000}",
                    "title": f"High-Entropy / Flagged File: {fname} (H={ent:.2f})",
                    "severity": sev,
                    "risk_score": risk_score,
                    "confidence": 91.0,
                    "endpoint": f"{hostname} ({os_name})",
                    "process_name": "Filesystem Monitor",
                    "mitre_technique": "T1486 - Data Encrypted for Impact" if is_susp_ext else "T1027 - High Entropy Artifact",
                    "source_type": "live_fs_entropy",
                    "is_demo": False,
                    "angle": _stable_angle(f"file:{fpath}"),
                    "distance": round(max(0.16, min(0.90, 1.0 - (risk_score / 110.0))), 2),
                    "detected_at": now_iso,
                })
    except Exception:
        pass

    return signals

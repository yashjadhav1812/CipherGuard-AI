from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from auth import get_current_user
from database import get_db
from models import Endpoint, BehavioralEvent, ThreatDetection, Incident, User

router = APIRouter(prefix="/api", tags=["Threat Intelligence, Digital Twin & Replay"])

RANSOMWARE_FAMILIES = [
    {
        "id": "lockbit",
        "name": "LockBit 3.0 (LockBit Black)",
        "first_seen": "2019 (v3 in 2022)",
        "severity": "Critical",
        "encryption": "AES-256 + RSA-2048 (partial fast-encrypt mode)",
        "extensions": [".lockbit", ".abcd"],
        "ransom_note": "Restore-My-Files.txt",
        "persistence": ["Registry Run keys", "Scheduled Tasks", "Group Policy deployment"],
        "mitre_techniques": ["T1486 - Data Encrypted for Impact", "T1490 - Inhibit System Recovery", "T1021 - Remote Services"],
        "characteristics": "Self-propagating via SMB/GPO, terminates security services, deletes shadow copies via vssadmin/WMI.",
        "attribution_note": "Reference profile only. Extension matching alone never confirms LockBit attribution.",
    },
    {
        "id": "blackcat",
        "name": "BlackCat / ALPHV",
        "first_seen": "2021",
        "severity": "Critical",
        "encryption": "ChaCha20 / AES (Rust-based cross-platform)",
        "extensions": [".alphv", ".sykffle"],
        "ransom_note": "RECOVER-[ID]-FILES.txt",
        "persistence": ["Windows Services", "PsExec lateral execution"],
        "mitre_techniques": ["T1486 - Data Encrypted for Impact", "T1059 - Command & Scripting", "T1078 - Valid Accounts"],
        "characteristics": "Written in Rust targeting Windows & Linux ESXi; uses intermittent encryption for speed.",
        "attribution_note": "Reference profile only. Behavioral correlation and binary analysis required.",
    },
    {
        "id": "wannacry",
        "name": "WannaCry",
        "first_seen": "2017",
        "severity": "High",
        "encryption": "AES-128-CBC + RSA-2048",
        "extensions": [".WNCRY", ".WNCYT"],
        "ransom_note": "@Please_Read_Me@.txt",
        "persistence": ["Windows Service (mssecsvc2.0)"],
        "mitre_techniques": ["T1210 - Exploitation of Remote Services (EternalBlue)", "T1486 - Data Encrypted for Impact"],
        "characteristics": "Wormable SMBv1 exploit propagation; checks kill-switch domain prior to execution.",
        "attribution_note": "Historical reference example.",
    },
    {
        "id": "ryuk",
        "name": "Ryuk",
        "first_seen": "2018",
        "severity": "Critical",
        "encryption": "AES-256 + RSA-4096",
        "extensions": [".RYK"],
        "ransom_note": "RyukReadMe.txt",
        "persistence": ["Registry Run keys", "Wake-on-LAN lateral targeting"],
        "mitre_techniques": ["T1486 - Data Encrypted for Impact", "T1489 - Service Stop", "T1490 - Inhibit System Recovery"],
        "characteristics": "Often follows TrickBot/BazarLoader initial access; stops database and backup services before encryption.",
        "attribution_note": "Reference profile only.",
    },
    {
        "id": "revil",
        "name": "REvil / Sodinokibi",
        "first_seen": "2019",
        "severity": "Critical",
        "encryption": "Salsa20 + Elliptic Curve (ECDH)",
        "extensions": ["Random 5-10 char alphanumeric"],
        "ransom_note": "[random]-readme.txt",
        "persistence": ["Safe Mode reboot bootcfg", "Registry RunOnce"],
        "mitre_techniques": ["T1486 - Data Encrypted for Impact", "T1562 - Impair Defenses", "T1490 - Inhibit System Recovery"],
        "characteristics": "Ransomware-as-a-Service; reboots hosts into Safe Mode to bypass endpoint security controls.",
        "attribution_note": "Reference profile only.",
    },
    {
        "id": "conti",
        "name": "Conti",
        "first_seen": "2020",
        "severity": "Critical",
        "encryption": "ChaCha20 + RSA-4096 (multi-threaded)",
        "extensions": [".CONTI"],
        "ransom_note": "CONTI_README.txt",
        "persistence": ["Cobalt Strike beacons", "Scheduled Tasks"],
        "mitre_techniques": ["T1486 - Data Encrypted for Impact", "T1047 - WMI", "T1490 - Inhibit System Recovery"],
        "characteristics": "High-speed multi-threaded I/O encryption targeting local and SMB network shares simultaneously.",
        "attribution_note": "Reference profile only.",
    },
]


@router.get("/intel/families")
def get_ransomware_families(current_user: User = Depends(get_current_user)):
    return {
        "families": RANSOMWARE_FAMILIES,
        "disclaimer": (
            "Family profiles are curated informational references. CipherGuard AI never attributes an attack "
            "solely from file extensions or superficial indicators."
        ),
    }


@router.get("/digital-twin/graph")
def get_digital_twin_graph(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    endpoints = db.query(Endpoint).all()
    events = db.query(BehavioralEvent).order_by(BehavioralEvent.timestamp.desc()).limit(15).all()

    nodes = []
    edges = []

    # Central SOC Gateway node
    nodes.append({
        "id": "soc-core",
        "label": "CipherGuard SOC Core",
        "type": "gateway",
        "severity": "Safe",
        "details": "Central telemetry & policy enforcement hub",
    })

    for ep in endpoints:
        sev = "Critical" if ep.risk_score >= 80 else ("High" if ep.risk_score >= 60 else ("Medium" if ep.risk_score >= 35 else "Safe"))
        ep_node_id = f"ep-{ep.id}"
        nodes.append({
            "id": ep_node_id,
            "label": ep.hostname,
            "type": "endpoint",
            "severity": sev,
            "risk_score": round(ep.risk_score, 1),
            "ip": ep.ip_address,
            "os": ep.os_name,
            "is_isolated": ep.is_isolated,
            "details": f"{ep.os_name} | {ep.ip_address} | Risk {ep.risk_score:.1f}",
        })
        edges.append({"source": "soc-core", "target": ep_node_id, "label": "isolated" if ep.is_isolated else "telemetry"})

    seen_procs = set()
    for ev in events:
        if not ev.process_name or not ev.endpoint_id:
            continue
        proc_key = f"proc-{ev.endpoint_id}-{ev.process_name}"
        if proc_key not in seen_procs:
            seen_procs.add(proc_key)
            nodes.append({
                "id": proc_key,
                "label": ev.process_name,
                "type": "process",
                "severity": ev.severity,
                "details": f"Parent: {ev.parent_process} | Cmd: {ev.command_line[:80]}",
            })
            edges.append({"source": f"ep-{ev.endpoint_id}", "target": proc_key, "label": ev.event_type})

        if ev.target_path:
            file_key = f"file-{ev.id}"
            short_path = ev.target_path.split("\\")[-1].split("/")[-1] or ev.target_path
            nodes.append({
                "id": file_key,
                "label": short_path,
                "type": "resource",
                "severity": ev.severity,
                "details": f"Path: {ev.target_path} | Files: {ev.files_affected} | ΔEntropy: {ev.entropy_delta:+.2f}",
            })
            edges.append({"source": proc_key, "target": file_key, "label": f"ΔH {ev.entropy_delta:+.2f}"})

    return {"nodes": nodes, "edges": edges}


@router.get("/replay/incidents")
def list_replayable_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    result = []
    for inc in incidents:
        ep_name = inc.endpoint.hostname if inc.endpoint else "Unknown"
        events = []
        if inc.endpoint_id:
            beh = (
                db.query(BehavioralEvent)
                .filter(BehavioralEvent.endpoint_id == inc.endpoint_id)
                .order_by(BehavioralEvent.timestamp.asc())
                .all()
            )
            for idx, b in enumerate(beh):
                events.append({
                    "step": idx + 1,
                    "timestamp": b.timestamp.strftime("%H:%M:%S") if b.timestamp else f"00:0{idx}",
                    "phase": b.event_type,
                    "process": b.process_name,
                    "target": b.target_path,
                    "severity": b.severity,
                    "risk_score": b.anomaly_score,
                    "files_affected": b.files_affected,
                    "entropy_delta": b.entropy_delta,
                    "description": f"{b.process_name} performed {b.event_type} ({b.files_affected} files, Δentropy {b.entropy_delta:+.2f})",
                })
        if len(events) < 2 and inc.timeline:
            existing_descs = {e["description"] for e in events}
            for idx, t in enumerate(inc.timeline):
                ev_text = t.get("event", "")
                if ev_text in existing_descs:
                    continue
                events.append({
                    "step": len(events) + 1,
                    "timestamp": t.get("time", "00:00"),
                    "phase": "incident_event",
                    "process": "system",
                    "target": ep_name,
                    "severity": t.get("severity", "Medium"),
                    "risk_score": 82.0 if t.get("severity") == "Critical" else (65.0 if t.get("severity") == "High" else 48.0),
                    "files_affected": 0,
                    "entropy_delta": 0.0,
                    "description": ev_text,
                })
        result.append({
            "id": inc.id,
            "incident_code": inc.incident_code,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "endpoint": ep_name,
            "steps": events,
        })

    # Add multi-step replay sequences for each Threat Detection Engine
    engine_replays = [
        {
            "id": "eng-entropy",
            "incident_code": "ENG-01",
            "title": "Behavioral Entropy Engine — Rapid Encryption Sequence",
            "severity": "Critical",
            "status": "Active",
            "endpoint": "Behavioral Entropy Engine",
            "steps": [
                {"step": 1, "timestamp": "00:00:01", "phase": "baseline_scan", "process": "fs_monitor", "target": "~/Documents", "severity": "Safe", "risk_score": 14.0, "files_affected": 0, "entropy_delta": 0.0, "description": "Baseline Shannon entropy recorded across user documents (avg H=4.12)."},
                {"step": 2, "timestamp": "00:00:04", "phase": "write_burst", "process": "crypt_worker.bin", "target": "~/Documents/Q4", "severity": "Medium", "risk_score": 52.0, "files_affected": 18, "entropy_delta": 1.65, "description": "Unusual file write burst detected: 18 files modified in 2.4s (ΔH +1.65)."},
                {"step": 3, "timestamp": "00:00:08", "phase": "entropy_spike", "process": "crypt_worker.bin", "target": "~/Documents/*.locked", "severity": "High", "risk_score": 79.0, "files_affected": 64, "entropy_delta": 2.94, "description": "High-entropy cipher transformation detected (H=7.91, ΔH +2.94)."},
                {"step": 4, "timestamp": "00:00:11", "phase": "containment_alert", "process": "CipherGuard-Core", "target": "Behavioral Entropy Engine", "severity": "Critical", "risk_score": 94.0, "files_affected": 64, "entropy_delta": 2.94, "description": "T1486 confirmed — Behavioral Entropy Engine triggered immediate process suspension."},
            ],
        },
        {
            "id": "eng-lineage",
            "incident_code": "ENG-02",
            "title": "Process Lineage & CLI Analyzer — Shadow Copy Tampering",
            "severity": "Critical",
            "status": "Active",
            "endpoint": "Process Lineage & CLI Analyzer",
            "steps": [
                {"step": 1, "timestamp": "00:00:01", "phase": "parent_spawn", "process": "winword.exe", "target": "powershell.exe", "severity": "Medium", "risk_score": 45.0, "files_affected": 0, "entropy_delta": 0.0, "description": "Anomalous parent-child tree: Office process spawned hidden PowerShell (-enc)."},
                {"step": 2, "timestamp": "00:00:03", "phase": "recon_cmd", "process": "powershell.exe", "target": "whoami /all", "severity": "High", "risk_score": 66.0, "files_affected": 0, "entropy_delta": 0.0, "description": "T1059 privilege & domain discovery command-line arguments intercepted."},
                {"step": 3, "timestamp": "00:00:06", "phase": "vss_tamper", "process": "vssadmin.exe", "target": "delete shadows /all", "severity": "Critical", "risk_score": 92.0, "files_affected": 0, "entropy_delta": 0.0, "description": "T1490 Volume Shadow Copy deletion attempt blocked by CLI Analyzer."},
                {"step": 4, "timestamp": "00:00:09", "phase": "tree_killed", "process": "CipherGuard-EDR", "target": "PID Tree", "severity": "Safe", "risk_score": 18.0, "files_affected": 0, "entropy_delta": 0.0, "description": "Malicious process tree terminated before backup snapshots were affected."},
            ],
        },
        {
            "id": "eng-ml",
            "incident_code": "ENG-03",
            "title": "Static ML Ensemble (RF + GB + IF) — Payload Triage",
            "severity": "High",
            "status": "Active",
            "endpoint": "Static ML Ensemble (RF + GB + IF)",
            "steps": [
                {"step": 1, "timestamp": "00:00:01", "phase": "hash_extraction", "process": "FileScanner", "target": "invoice_macro.exe", "severity": "Low", "risk_score": 25.0, "files_affected": 1, "entropy_delta": 0.0, "description": "SHA-256 computed and PE header parsed safely without binary execution."},
                {"step": 2, "timestamp": "00:00:03", "phase": "pe_section_audit", "process": "PEParser", "target": ".upx1 / .rsrc", "severity": "Medium", "risk_score": 58.0, "files_affected": 1, "entropy_delta": 2.1, "description": "Packed UPX section detected with abnormal import table (CryptEncrypt, VirtualAlloc)."},
                {"step": 3, "timestamp": "00:00:05", "phase": "ensemble_vote", "process": "RF+GB+IF", "target": "ML Pipeline", "severity": "Critical", "risk_score": 89.0, "files_affected": 1, "entropy_delta": 2.4, "description": "T1027 Obfuscated Payload classified Malicious (96.4% confidence) and quarantined."},
            ],
        },
        {
            "id": "eng-early",
            "incident_code": "ENG-04",
            "title": "Predictive Early-Warning Scorer — Pre-Encryption Escalation",
            "severity": "High",
            "status": "Active",
            "endpoint": "Predictive Early-Warning Scorer",
            "steps": [
                {"step": 1, "timestamp": "00:00:02", "phase": "weak_signal", "process": "svchost_upd.exe", "target": "C:\\Users\\Public", "severity": "Low", "risk_score": 31.0, "files_affected": 2, "entropy_delta": 0.2, "description": "Unrecognized binary dropped in Public directory; early-warning watch started."},
                {"step": 2, "timestamp": "00:00:05", "phase": "directory_enum", "process": "svchost_upd.exe", "target": "Shares / Docs", "severity": "Medium", "risk_score": 59.0, "files_affected": 12, "entropy_delta": 0.4, "description": "Rapid directory enumeration correlated across 3 sensitive folders."},
                {"step": 3, "timestamp": "00:00:08", "phase": "pre_encrypt_warn", "process": "EarlyWarningAI", "target": "SOC Alert", "severity": "High", "risk_score": 84.0, "files_affected": 14, "entropy_delta": 1.1, "description": "Pre-encryption risk crossed High threshold (84.0) — preventive containment advised."},
                {"step": 4, "timestamp": "00:00:10", "phase": "prevented", "process": "CipherGuard-SOAR", "target": "Endpoint Isolated", "severity": "Safe", "risk_score": 15.0, "files_affected": 14, "entropy_delta": 0.0, "description": "Endpoint isolated prior to mass encryption; 99.8% of user files preserved."},
            ],
        },
        {
            "id": "eng-net",
            "incident_code": "ENG-05",
            "title": "Network & Socket Guard — C2 Beacon & Lateral Scan",
            "severity": "High",
            "status": "Active",
            "endpoint": "Network & Socket Guard",
            "steps": [
                {"step": 1, "timestamp": "00:00:01", "phase": "socket_open", "process": "ncat_helper", "target": "0.0.0.0:4444", "severity": "Medium", "risk_score": 54.0, "files_affected": 0, "entropy_delta": 0.0, "description": "Unexpected wildcard listening TCP socket opened on port 4444."},
                {"step": 2, "timestamp": "00:00:04", "phase": "c2_beacon", "process": "ncat_helper", "target": "185.220.101.4:443", "severity": "High", "risk_score": 76.0, "files_affected": 0, "entropy_delta": 0.0, "description": "T1071 periodic encrypted C2 beacon detected every 1.5s to external IP."},
                {"step": 3, "timestamp": "00:00:07", "phase": "smb_sweep", "process": "ncat_helper", "target": "10.0.4.0/24:445", "severity": "Critical", "risk_score": 88.0, "files_affected": 0, "entropy_delta": 0.0, "description": "T1021 lateral SMB port-445 sweep blocked; socket closed and host quarantined."},
            ],
        },
    ]
    result.extend(engine_replays)
    return result

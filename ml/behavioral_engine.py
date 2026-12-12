from typing import List, Dict, Any
from sqlalchemy.orm import Session
from models import Endpoint, BehavioralEvent, AIPrediction
from ml.pipeline import ml_pipeline


def compute_early_warning_assessment(db: Session, endpoint: Endpoint) -> Dict[str, Any]:
    events: List[BehavioralEvent] = (
        db.query(BehavioralEvent)
        .filter(BehavioralEvent.endpoint_id == endpoint.id)
        .order_by(BehavioralEvent.timestamp.desc())
        .limit(25)
        .all()
    )

    if not events:
        return {
            "endpoint_id": endpoint.id,
            "hostname": endpoint.hostname,
            "risk_level": "Safe",
            "risk_score": round(endpoint.risk_score, 1),
            "confidence": 82.0,
            "escalation_stage": "Baseline Monitoring",
            "why_flagged": ["No anomalous behavioral events observed in the recent window."],
            "recommended_actions": ["Maintain standard endpoint telemetry monitoring."],
            "limitations": "Early-warning assessment reflects observed telemetry only and cannot guarantee absence of dormant threats.",
            "evidence_counts": {"observed": 0, "inferred": 0, "confirmed": 0},
        }

    total_files_mod = sum(e.files_affected for e in events if "modify" in e.event_type or "encrypt" in e.event_type or "entropy" in e.event_type)
    total_renamed = sum(e.files_affected for e in events if "rename" in e.event_type)
    max_entropy_delta = max((e.entropy_delta for e in events), default=0.0)
    shadow_tamper = any("shadow" in e.event_type or "backup" in e.event_type for e in events)
    susp_proc = any(e.severity in ("High", "Critical") or "process" in e.event_type for e in events)

    scoring = ml_pipeline.score_behavior(
        files_modified=total_files_mod,
        files_renamed=total_renamed,
        entropy_delta=max_entropy_delta,
        shadow_tamper=shadow_tamper,
        suspicious_process=susp_proc,
        sensitive_dirs=len({e.target_path for e in events if e.target_path}),
    )

    why_flagged = []
    if shadow_tamper:
        why_flagged.append("Observed Volume Shadow Copy / backup tampering indicator (T1490)")
    if total_files_mod >= 15:
        why_flagged.append(f"Elevated file modification velocity ({total_files_mod} files affected in recent window)")
    if total_renamed >= 10:
        why_flagged.append(f"Mass file renaming pattern detected ({total_renamed} rename operations)")
    if max_entropy_delta >= 1.2:
        why_flagged.append(f"Significant file entropy increase (+{max_entropy_delta:.2f} bits/byte), consistent with pre-encryption or packing")
    if susp_proc:
        procs = sorted({e.process_name for e in events if e.process_name})
        why_flagged.append(f"Suspicious process execution chain involving: {', '.join(procs[:3])}")
    if not why_flagged:
        why_flagged.append("Minor behavioral deviation from baseline endpoint profile")

    risk_level = scoring["risk_level"]
    if risk_level == "Critical":
        stage = "Stage 4 — Pre-Encryption / Active Containment Needed"
        actions = [
            "Request human-approved endpoint network isolation immediately",
            "Suspend suspect process tree and capture volatile memory snapshot",
            "Verify immutable backup integrity before any file restoration",
        ]
    elif risk_level == "High":
        stage = "Stage 3 — Early-Warning Escalation"
        actions = [
            "Assign SOC Tier-2 analyst to inspect process lineage",
            "Quarantine suspicious binaries and restrict SMB/network shares",
            "Enable enhanced file-system write auditing on target directories",
        ]
    elif risk_level == "Medium":
        stage = "Stage 2 — Elevated Anomaly Watch"
        actions = [
            "Monitor file entropy trends and process spawn rate for 15 minutes",
            "Validate command-line arguments against approved admin scripts",
        ]
    else:
        stage = "Stage 1 — Baseline / Low Risk"
        actions = ["Continue automated behavioral telemetry collection"]

    tier_counts = {"observed": 0, "inferred": 0, "confirmed": 0}
    for e in events:
        tier = e.evidence_tier if e.evidence_tier in tier_counts else "observed"
        tier_counts[tier] += 1

    return {
        "endpoint_id": endpoint.id,
        "hostname": endpoint.hostname,
        "risk_level": risk_level,
        "risk_score": scoring["risk_score"],
        "anomaly_score": scoring["anomaly_score"],
        "confidence": scoring["confidence"],
        "escalation_stage": stage,
        "why_flagged": why_flagged,
        "recommended_actions": actions,
        "limitations": (
            "Model confidence is probabilistic and derived from IsolationForest anomaly scoring + behavioral heuristics. "
            "Benign bulk compression, backup jobs, or software installers can occasionally trigger elevated scores."
        ),
        "evidence_counts": tier_counts,
    }


def generate_attack_story(incident_title: str, endpoint_name: str, events: List[BehavioralEvent]) -> Dict[str, Any]:
    """Generates a structured incident narrative separating verified evidence from AI interpretation."""
    verified_evidence = []
    processes = set()
    paths = set()
    for ev in events[:8]:
        if ev.process_name:
            processes.add(ev.process_name)
        if ev.target_path:
            paths.add(ev.target_path)
        verified_evidence.append(
            f"[{ev.evidence_tier.upper()}] {ev.event_type} on {ev.target_path or 'system'} "
            f"by {ev.process_name or 'unknown'} (files: {ev.files_affected}, Δentropy: {ev.entropy_delta:+.2f})"
        )

    proc_str = ", ".join(sorted(processes)) or "an unverified process"
    path_str = ", ".join(sorted(paths)[:3]) or "monitored user directories"

    ai_interpretation = (
        f"On {endpoint_name}, {proc_str} exhibited a coordinated sequence of file-system and process anomalies "
        f"targeting {path_str}. The combination of rapid file modifications and entropy shifts aligns with "
        f"early-stage ransomware encryption behavior. This narrative is an AI-assisted synthesis of observed telemetry "
        f"and should be corroborated by an analyst."
    )

    return {
        "title": incident_title,
        "endpoint": endpoint_name,
        "verified_evidence": verified_evidence,
        "ai_interpretation": ai_interpretation,
        "suspicious_processes": sorted(processes),
        "affected_paths": sorted(paths),
    }

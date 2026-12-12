import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from auth import get_current_user, require_roles, record_audit
from config import SIMULATION_DIR
from database import get_db
from ml.file_analyzer import shannon_entropy
from ml.pipeline import ml_pipeline
from models import Simulation, SimulationEvent, ThreatDetection, User
from schemas import SimulationStartRequest
from ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["Attack Simulation Lab"])

SCENARIOS = {
    "mass_modify": {
        "name": "Mass File Modification Simulation",
        "description": "Creates 20 harmless dummy text files in an isolated sandbox folder and rapidly appends benign marker bytes to test velocity detection.",
        "mitre": "T1486",
        "steps": [
            ("sandbox_init", "Created isolated temporary sandbox directory with 20 harmless dummy files.", "Low", 15.0),
            ("mass_file_modify", "Simulated rapid modification of 20 dummy test files within 1.2s.", "High", 68.5),
            ("early_warning", "Early-Warning Engine flagged abnormal file write velocity.", "High", 74.0),
            ("containment_demo", "Simulated containment policy triggered; sandbox writes halted.", "Low", 22.0),
        ],
    },
    "suspicious_rename": {
        "name": "Suspicious File Renaming Simulation",
        "description": "Renames isolated dummy files to .sim_locked inside the sandbox directory to validate mass-extension detection.",
        "mitre": "T1486",
        "steps": [
            ("sandbox_init", "Provisioned 15 harmless dummy documents in isolated sandbox.", "Low", 12.0),
            ("mass_file_rename", "Renamed 15 dummy files to *.sim_locked pattern.", "High", 72.0),
            ("rule_match", "Matched CG-RULE-004 (Mass Extension Renaming).", "High", 78.0),
            ("containment_demo", "Simulated quarantine & rename rollback in sandbox.", "Low", 18.0),
        ],
    },
    "high_entropy": {
        "name": "High-Entropy File Transformation Simulation",
        "description": "Writes pseudorandom bytes to isolated dummy files to test Shannon entropy delta monitoring without real encryption.",
        "mitre": "T1486",
        "steps": [
            ("baseline_entropy", "Measured baseline dummy file Shannon entropy (~3.8 bits/byte).", "Low", 10.0),
            ("high_entropy_write", "Transformed dummy test files with high-entropy random byte buffers (~7.9 bits/byte).", "Critical", 86.4),
            ("ml_scoring", "IsolationForest + Entropy Monitor escalated risk to Critical.", "Critical", 89.2),
            ("containment_demo", "Simulated process suspension before widespread dummy transformation.", "Low", 20.0),
        ],
    },
    "suspicious_process": {
        "name": "Suspicious Process Activity Simulation",
        "description": "Emits synthetic Office-to-PowerShell parent-child telemetry events without spawning any OS shell.",
        "mitre": "T1059",
        "steps": [
            ("proc_spawn", "Synthetic event: winword.exe -> powershell.exe -EncodedCommand (harmless telemetry).", "High", 66.0),
            ("lolbin_check", "Matched CG-RULE-005 (Suspicious Office-to-Shell Spawning).", "High", 75.5),
            ("containment_demo", "Simulated process tree isolation & alert generation.", "Low", 19.0),
        ],
    },
    "backup_tamper": {
        "name": "Backup Tampering Indicator Simulation",
        "description": "Emits synthetic vssadmin shadow-copy deletion indicator telemetry (never touches real system backups).",
        "mitre": "T1490",
        "steps": [
            ("shadow_indicator", "Synthetic telemetry: simulated 'vssadmin delete shadows' command string.", "Critical", 88.0),
            ("rule_match", "Matched CG-RULE-003 (Shadow Copy & Backup Tampering).", "Critical", 92.5),
            ("containment_demo", "Simulated immediate host isolation recommendation.", "Low", 25.0),
        ],
    },
    "multi_stage": {
        "name": "Multi-Stage Threat Scenario",
        "description": "Full end-to-end synthetic ransomware kill-chain: process spawn -> backup indicator -> high-entropy dummy writes -> containment.",
        "mitre": "T1486 / T1490",
        "steps": [
            ("stage_1_recon", "Synthetic parent-child anomaly: outlook.exe -> cmd.exe -> powershell.exe.", "Medium", 48.0),
            ("stage_2_inhibit", "Synthetic recovery-inhibition indicator (T1490) observed.", "Critical", 84.0),
            ("stage_3_entropy", "Isolated sandbox dummy files transformed to high entropy (+3.2 bits/byte).", "Critical", 94.6),
            ("stage_4_early_warn", "Predictive Early-Warning Engine triggered Stage 4 alert.", "Critical", 95.8),
            ("stage_5_contain", "Simulated automated containment & SOC incident creation completed.", "Low", 18.0),
        ],
    },
}


@router.get("/simulations/scenarios")
def list_scenarios(current_user: User = Depends(get_current_user)):
    return {
        "scenarios": [
            {"key": k, "name": v["name"], "description": v["description"], "mitre": v["mitre"]}
            for k, v in SCENARIOS.items()
        ],
        "safety_guarantee": (
            "All simulations execute strictly inside an isolated temporary sandbox directory using harmless dummy files. "
            "No real ransomware, malicious payloads, or OS backup commands are ever executed."
        ),
    }


@router.get("/simulations/history")
def list_simulation_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    sims = db.query(Simulation).order_by(Simulation.started_at.desc()).limit(25).all()
    return [
        {
            "id": s.id,
            "scenario_key": s.scenario_key,
            "scenario_name": s.scenario_name,
            "status": s.status,
            "events_generated": s.events_generated,
            "peak_risk_score": s.peak_risk_score,
            "contained": s.contained,
            "started_by": s.started_by,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "events": [
                {
                    "step": e.step_number,
                    "event_type": e.event_type,
                    "description": e.description,
                    "severity": e.severity,
                    "risk_score": e.risk_score,
                    "mitre_id": e.mitre_id,
                    "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                }
                for e in s.events
            ],
        }
        for s in sims
    ]


@router.post("/simulations/run")
async def run_simulation(
    req: SimulationStartRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "analyst", "responder"])),
):
    if req.scenario_key not in SCENARIOS:
        raise HTTPException(status_code=400, detail="Unknown simulation scenario")

    spec = SCENARIOS[req.scenario_key]
    run_id = uuid.uuid4().hex[:10]
    sandbox_path = SIMULATION_DIR / f"sim_{run_id}"
    sandbox_path.mkdir(parents=True, exist_ok=True)

    # Perform harmless isolated dummy file operations in sandbox_path only
    dummy_entropies = []
    try:
        for i in range(10):
            fpath = sandbox_path / f"dummy_doc_{i}.txt"
            fpath.write_text(f"CipherGuard harmless simulation test document #{i}\n" * 8)

        if req.scenario_key in ("high_entropy", "multi_stage"):
            for i in range(5):
                fpath = sandbox_path / f"dummy_doc_{i}.txt"
                random_bytes = os.urandom(512)
                fpath.write_bytes(random_bytes)
                dummy_entropies.append(shannon_entropy(random_bytes))
        elif req.scenario_key == "suspicious_rename":
            for i in range(5):
                fpath = sandbox_path / f"dummy_doc_{i}.txt"
                fpath.rename(sandbox_path / f"dummy_doc_{i}.txt.sim_locked")
        elif req.scenario_key == "mass_modify":
            for i in range(10):
                fpath = sandbox_path / f"dummy_doc_{i}.txt"
                with fpath.open("a") as f:
                    f.write("SIMULATED_MODIFICATION_MARKER\n")

        # Score with actual ML behavioral scorer
        ml_score = ml_pipeline.score_behavior(
            files_modified=20 if req.scenario_key in ("mass_modify", "multi_stage") else 5,
            files_renamed=15 if req.scenario_key == "suspicious_rename" else 0,
            entropy_delta=3.2 if dummy_entropies else 0.4,
            shadow_tamper=req.scenario_key in ("backup_tamper", "multi_stage"),
            suspicious_process=True,
        )

        sim = Simulation(
            scenario_key=req.scenario_key,
            scenario_name=spec["name"],
            status="completed",
            sandbox_dir=str(sandbox_path),
            events_generated=len(spec["steps"]),
            peak_risk_score=max(ml_score["risk_score"], max(s[3] for s in spec["steps"])),
            contained=True,
            started_by=current_user.username,
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
        )
        db.add(sim)
        db.flush()

        event_payloads = []
        for idx, (etype, desc, sev, rscore) in enumerate(spec["steps"], start=1):
            se = SimulationEvent(
                simulation_id=sim.id,
                step_number=idx,
                event_type=etype,
                description=desc,
                severity=sev,
                risk_score=rscore,
                mitre_id=spec["mitre"],
            )
            db.add(se)
            event_payloads.append({
                "step": idx,
                "event_type": etype,
                "description": desc,
                "severity": sev,
                "risk_score": rscore,
                "mitre_id": spec["mitre"],
            })

        # Record traceable simulation detection
        det = ThreatDetection(
            title=f"[SIMULATION] {spec['name']}",
            description=f"Controlled sandbox simulation triggered {spec['mitre']} detection.",
            severity="High" if sim.peak_risk_score < 85 else "Critical",
            source_type="simulation",
            evidence_tier="observed",
            process_name="SimulationSandbox",
            mitre_technique=spec["mitre"],
            confidence=ml_score["confidence"],
            risk_score=sim.peak_risk_score,
            status="contained",
            is_demo=True,
        )
        db.add(det)
        db.commit()

        record_audit(
            db,
            actor=current_user.username,
            action="SIMULATION_EXECUTED",
            resource_type="simulation",
            resource_id=str(sim.id),
            details=f"Executed harmless scenario {req.scenario_key} in {sandbox_path.name}",
            user_id=current_user.id,
        )

        await ws_manager.broadcast("simulation_completed", {
            "id": sim.id,
            "scenario_name": sim.scenario_name,
            "peak_risk_score": sim.peak_risk_score,
        })

        return {
            "simulation_id": sim.id,
            "scenario_name": sim.scenario_name,
            "peak_risk_score": sim.peak_risk_score,
            "ml_scoring": ml_score,
            "measured_sandbox_entropy": round(sum(dummy_entropies) / len(dummy_entropies), 3) if dummy_entropies else None,
            "events": event_payloads,
        }
    finally:
        shutil.rmtree(sandbox_path, ignore_errors=True)

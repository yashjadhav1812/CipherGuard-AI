from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from auth import get_current_user, require_roles, record_audit
from database import get_db
from ml.behavioral_engine import compute_early_warning_assessment
from ml.pipeline import ml_pipeline
from models import BehavioralEvent, DetectionRule, Endpoint, FileScan, ThreatDetection, User
from schemas import DetectionRuleUpdateRequest, BehavioralIngestRequest
from ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["Detection & AI Intelligence"])


@router.get("/behavioral/events")
def list_behavioral_events(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    events = db.query(BehavioralEvent).order_by(BehavioralEvent.timestamp.desc()).limit(60).all()
    ep_map = {e.id: e.hostname for e in db.query(Endpoint).all()}
    return [
        {
            "id": ev.id,
            "endpoint_id": ev.endpoint_id,
            "hostname": ep_map.get(ev.endpoint_id, "Unknown"),
            "event_type": ev.event_type,
            "evidence_tier": ev.evidence_tier,
            "severity": ev.severity,
            "process_name": ev.process_name,
            "parent_process": ev.parent_process,
            "command_line": ev.command_line,
            "target_path": ev.target_path,
            "files_affected": ev.files_affected,
            "entropy_delta": ev.entropy_delta,
            "anomaly_score": ev.anomaly_score,
            "is_demo": ev.is_demo,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        }
        for ev in events
    ]


@router.post("/behavioral/ingest")
async def ingest_behavioral_event(
    req: BehavioralIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ep = db.query(Endpoint).filter(Endpoint.id == req.endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    scoring = ml_pipeline.score_behavior(
        files_modified=req.files_affected,
        files_renamed=req.files_affected if "rename" in req.event_type else 0,
        entropy_delta=req.entropy_delta,
        shadow_tamper="shadow" in req.event_type or "backup" in req.event_type,
        suspicious_process=True,
    )

    ev = BehavioralEvent(
        endpoint_id=ep.id,
        event_type=req.event_type,
        evidence_tier="observed",
        severity=scoring["risk_level"] if scoring["risk_level"] != "Safe" else "Low",
        process_name=req.process_name,
        parent_process=req.parent_process,
        command_line=req.command_line,
        target_path=req.target_path,
        files_affected=req.files_affected,
        entropy_delta=req.entropy_delta,
        anomaly_score=scoring["anomaly_score"],
        is_demo=False,
        timestamp=datetime.now(timezone.utc),
    )
    db.add(ev)
    ep.risk_score = max(ep.risk_score, scoring["risk_score"])
    ep.last_activity = datetime.now(timezone.utc)
    db.commit()
    db.refresh(ev)

    await ws_manager.broadcast("behavioral_event", {
        "id": ev.id,
        "hostname": ep.hostname,
        "event_type": ev.event_type,
        "severity": ev.severity,
        "risk_score": scoring["risk_score"],
    })
    return {"id": ev.id, "scoring": scoring}


@router.get("/behavioral/rules")
def list_detection_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rules = db.query(DetectionRule).order_by(DetectionRule.rule_id).all()
    return [
        {
            "id": r.id,
            "rule_id": r.rule_id,
            "name": r.name,
            "description": r.description,
            "category": r.category,
            "severity": r.severity,
            "threshold": r.threshold,
            "enabled": r.enabled,
            "mitre_technique": r.mitre_technique,
        }
        for r in rules
    ]


@router.patch("/behavioral/rules/{rule_id}")
def update_detection_rule(
    rule_id: int,
    req: DetectionRuleUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "analyst"])),
):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    if req.enabled is not None:
        rule.enabled = req.enabled
    if req.threshold is not None:
        rule.threshold = req.threshold
    if req.severity is not None:
        rule.severity = req.severity
    db.commit()
    record_audit(
        db, actor=current_user.username, action="RULE_UPDATED",
        resource_type="detection_rule", resource_id=rule.rule_id,
        details=f"Updated {rule.rule_id}: enabled={rule.enabled}, threshold={rule.threshold}",
        user_id=current_user.id,
    )
    return {"status": "updated", "rule_id": rule.rule_id}


@router.get("/early-warning/assessments")
def get_early_warning_assessments(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    endpoints = db.query(Endpoint).order_by(Endpoint.risk_score.desc()).all()
    assessments = [compute_early_warning_assessment(db, ep) for ep in endpoints]
    return {
        "assessments": assessments,
        "model_note": (
            "Early-warning scores combine IsolationForest anomaly scoring with behavioral velocity heuristics. "
            "Predictions are probabilistic indicators, not deterministic guarantees."
        ),
    }


@router.get("/ai/intelligence")
def get_ai_intelligence(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    recent_scans = db.query(FileScan).order_by(FileScan.created_at.desc()).limit(10).all()
    recent_detections = db.query(ThreatDetection).order_by(ThreatDetection.detected_at.desc()).limit(10).all()

    return {
        "evaluation": ml_pipeline.evaluation_report,
        "explainable_scans": [
            {
                "id": s.id,
                "target": s.filename,
                "target_type": "File",
                "prediction": s.classification,
                "confidence": s.confidence,
                "risk_score": s.risk_score,
                "indicators": s.indicators,
                "feature_contributions": s.shap_explanation,
                "timestamp": s.created_at.isoformat() if s.created_at else None,
            }
            for s in recent_scans
        ],
        "explainable_detections": [
            {
                "id": d.id,
                "target": d.process_name or d.title,
                "target_type": "Behavioral",
                "prediction": d.severity,
                "confidence": d.confidence,
                "risk_score": d.risk_score,
                "reason": d.description,
                "evidence_tier": d.evidence_tier,
                "mitre_technique": d.mitre_technique,
                "timestamp": d.detected_at.isoformat() if d.detected_at else None,
            }
            for d in recent_detections
        ],
    }


@router.post("/ai/retrain")
def retrain_ml_models(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin"])),
):
    report = ml_pipeline.train_and_evaluate()
    record_audit(
        db, actor=current_user.username, action="ML_MODELS_RETRAINED",
        resource_type="ml_pipeline", details=f"Active model: {report.get('active_model')}",
        user_id=current_user.id,
    )
    return report

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from auth import get_current_user, require_roles, record_audit
from database import get_db
from ml.behavioral_engine import compute_early_warning_assessment
from models import Endpoint, BehavioralEvent, ThreatDetection, User
from schemas import EndpointIsolationRequest
from ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["Endpoints"])


@router.get("/endpoints")
def list_endpoints(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    endpoints = db.query(Endpoint).order_by(Endpoint.risk_score.desc()).all()
    return [
        {
            "id": e.id,
            "hostname": e.hostname,
            "ip_address": e.ip_address,
            "os_name": e.os_name,
            "os_version": e.os_version,
            "agent_version": e.agent_version,
            "agent_status": e.agent_status,
            "health_status": e.health_status,
            "risk_score": round(e.risk_score, 1),
            "suspicious_processes": e.suspicious_processes,
            "department": e.department,
            "is_isolated": e.is_isolated,
            "is_demo": e.is_demo,
            "last_activity": e.last_activity.isoformat() if e.last_activity else None,
        }
        for e in endpoints
    ]


@router.get("/endpoints/{endpoint_id}")
def get_endpoint_details(
    endpoint_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ep = db.query(Endpoint).filter(Endpoint.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    events = (
        db.query(BehavioralEvent)
        .filter(BehavioralEvent.endpoint_id == ep.id)
        .order_by(BehavioralEvent.timestamp.desc())
        .limit(20)
        .all()
    )
    detections = (
        db.query(ThreatDetection)
        .filter(ThreatDetection.endpoint_id == ep.id)
        .order_by(ThreatDetection.detected_at.desc())
        .limit(15)
        .all()
    )
    early_warning = compute_early_warning_assessment(db, ep)

    return {
        "endpoint": {
            "id": ep.id,
            "hostname": ep.hostname,
            "ip_address": ep.ip_address,
            "os_name": ep.os_name,
            "os_version": ep.os_version,
            "agent_version": ep.agent_version,
            "agent_status": ep.agent_status,
            "health_status": ep.health_status,
            "risk_score": round(ep.risk_score, 1),
            "suspicious_processes": ep.suspicious_processes,
            "department": ep.department,
            "is_isolated": ep.is_isolated,
            "is_demo": ep.is_demo,
            "last_activity": ep.last_activity.isoformat() if ep.last_activity else None,
        },
        "early_warning": early_warning,
        "behavioral_events": [
            {
                "id": ev.id,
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
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            }
            for ev in events
        ],
        "detections": [
            {
                "id": d.id,
                "title": d.title,
                "severity": d.severity,
                "confidence": d.confidence,
                "mitre_technique": d.mitre_technique,
                "status": d.status,
                "detected_at": d.detected_at.isoformat() if d.detected_at else None,
            }
            for d in detections
        ],
    }


@router.post("/endpoints/{endpoint_id}/isolate")
async def toggle_endpoint_isolation(
    endpoint_id: int,
    req: EndpointIsolationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "responder"])),
):
    if not req.approved_by_human:
        raise HTTPException(
            status_code=400,
            detail="Human authorization confirmation is required before isolating or reconnecting an endpoint.",
        )

    ep = db.query(Endpoint).filter(Endpoint.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    ep.is_isolated = req.isolate
    ep.agent_status = "isolated" if req.isolate else "online"
    ep.health_status = "isolated" if req.isolate else ("warning" if ep.risk_score >= 45 else "healthy")
    ep.last_activity = datetime.now(timezone.utc)
    db.commit()

    action_name = "ENDPOINT_ISOLATED" if req.isolate else "ENDPOINT_RECONNECTED"
    record_audit(
        db,
        actor=current_user.username,
        action=action_name,
        resource_type="endpoint",
        resource_id=str(ep.id),
        details=f"{ep.hostname}: {req.reason}",
        user_id=current_user.id,
    )

    await ws_manager.broadcast("endpoint_updated", {
        "id": ep.id,
        "hostname": ep.hostname,
        "is_isolated": ep.is_isolated,
        "agent_status": ep.agent_status,
    })

    return {
        "status": "isolated" if ep.is_isolated else "online",
        "hostname": ep.hostname,
        "message": f"Endpoint {ep.hostname} {'isolated' if ep.is_isolated else 'restored to network'} with audit record.",
    }

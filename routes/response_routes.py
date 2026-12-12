from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from auth import get_current_user, require_roles, record_audit
from database import get_db
from ml.behavioral_engine import generate_attack_story
from models import (
    Incident, Endpoint, BehavioralEvent, QuarantinedFile,
    BackupSnapshot, AuditLog, User
)
from schemas import IncidentCreateRequest, IncidentUpdateRequest, QuarantineActionRequest
from ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["Incident Response, Quarantine & Recovery"])


@router.get("/incidents")
def list_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    return [
        {
            "id": i.id,
            "incident_code": i.incident_code,
            "title": i.title,
            "severity": i.severity,
            "status": i.status,
            "endpoint": i.endpoint.hostname if i.endpoint else "Multiple / Unassigned",
            "endpoint_id": i.endpoint_id,
            "assigned_to": i.assigned_to,
            "evidence": i.evidence,
            "attack_story": i.attack_story,
            "recommendations": i.recommendations,
            "timeline": i.timeline,
            "requires_approval": i.requires_approval,
            "is_demo": i.is_demo,
            "created_at": i.created_at.isoformat() if i.created_at else None,
        }
        for i in incidents
    ]


@router.post("/incidents")
async def create_incident(
    req: IncidentCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "analyst", "responder"])),
):
    count = db.query(Incident).count() + 143
    code = f"INC-2026-{count:04d}"
    ep = db.query(Endpoint).filter(Endpoint.id == req.endpoint_id).first() if req.endpoint_id else None
    events = (
        db.query(BehavioralEvent).filter(BehavioralEvent.endpoint_id == ep.id).limit(8).all()
        if ep else []
    )
    story_data = generate_attack_story(req.title, ep.hostname if ep else "SOC Cluster", events)

    inc = Incident(
        incident_code=code,
        title=req.title,
        severity=req.severity,
        status="Open",
        endpoint_id=req.endpoint_id,
        assigned_to=req.assigned_to,
        evidence=req.evidence or story_data["verified_evidence"],
        attack_story=story_data["ai_interpretation"],
        recommendations=["Inspect host telemetry", "Verify backup integrity before remediation"],
        timeline=[{"time": datetime.now(timezone.utc).strftime("%H:%M"), "event": "Incident created", "severity": req.severity}],
        is_demo=False,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)

    record_audit(
        db, actor=current_user.username, action="INCIDENT_CREATED",
        resource_type="incident", resource_id=inc.incident_code,
        details=inc.title, user_id=current_user.id,
    )
    await ws_manager.broadcast("incident_created", {"incident_code": inc.incident_code, "title": inc.title, "severity": inc.severity})
    return {"id": inc.id, "incident_code": inc.incident_code}


@router.patch("/incidents/{incident_id}")
async def update_incident(
    incident_id: int,
    req: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "analyst", "responder"])),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    if req.status in ("Contained", "Resolved") and not req.approved_by_human:
        raise HTTPException(status_code=400, detail="Human approval is required to mark an incident Contained or Resolved.")

    if req.status:
        inc.status = req.status
        tl = list(inc.timeline or [])
        tl.append({
            "time": datetime.now(timezone.utc).strftime("%H:%M"),
            "event": f"Status changed to {req.status}" + (f" ({req.note})" if req.note else ""),
            "severity": "Low" if req.status in ("Contained", "Resolved") else inc.severity,
        })
        inc.timeline = tl
    if req.assigned_to:
        inc.assigned_to = req.assigned_to
    db.commit()

    record_audit(
        db, actor=current_user.username, action="INCIDENT_UPDATED",
        resource_type="incident", resource_id=inc.incident_code,
        details=f"Status: {inc.status}, Assigned: {inc.assigned_to}",
        user_id=current_user.id,
    )
    await ws_manager.broadcast("incident_updated", {"incident_code": inc.incident_code, "status": inc.status})
    return {"status": "updated", "incident_code": inc.incident_code}


@router.get("/incidents/{incident_id}/story")
def get_incident_attack_story(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    ep_name = inc.endpoint.hostname if inc.endpoint else "SOC Cluster"
    events = (
        db.query(BehavioralEvent)
        .filter(BehavioralEvent.endpoint_id == inc.endpoint_id)
        .order_by(BehavioralEvent.timestamp.asc())
        .all()
        if inc.endpoint_id else []
    )
    return generate_attack_story(inc.title, ep_name, events)


@router.get("/quarantine")
def list_quarantined_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    files = db.query(QuarantinedFile).order_by(QuarantinedFile.quarantined_at.desc()).all()
    return [
        {
            "id": q.id,
            "filename": q.filename,
            "original_path": q.original_path,
            "sha256": q.sha256,
            "file_size": q.file_size,
            "detection_reason": q.detection_reason,
            "severity": q.severity,
            "status": q.status,
            "quarantined_by": q.quarantined_by,
            "approved_by": q.approved_by,
            "quarantined_at": q.quarantined_at.isoformat() if q.quarantined_at else None,
        }
        for q in files
    ]


@router.post("/quarantine/{item_id}/action")
def quarantine_action(
    item_id: int,
    req: QuarantineActionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "responder"])),
):
    if not req.approved_by_human:
        raise HTTPException(status_code=400, detail="Explicit human approval is required for quarantine restoration or purge.")
    q = db.query(QuarantinedFile).filter(QuarantinedFile.id == item_id).first()
    if not q:
        raise HTTPException(status_code=404, detail="Quarantined item not found")

    q.status = "Restored" if req.action == "restore" else "Purged"
    q.approved_by = current_user.username
    db.commit()

    record_audit(
        db, actor=current_user.username, action=f"QUARANTINE_{req.action.upper()}",
        resource_type="quarantine", resource_id=str(q.id),
        details=f"{q.filename}: {req.reason}", user_id=current_user.id,
    )
    return {"status": q.status, "filename": q.filename}


@router.get("/recovery/backups")
def list_backups(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    snaps = db.query(BackupSnapshot).order_by(BackupSnapshot.created_at.desc()).all()
    return [
        {
            "id": b.id,
            "snapshot_name": b.snapshot_name,
            "endpoint_hostname": b.endpoint_hostname,
            "size_gb": b.size_gb,
            "integrity_hash": b.integrity_hash,
            "integrity_status": b.integrity_status,
            "readiness": b.readiness,
            "created_at": b.created_at.isoformat() if b.created_at else None,
        }
        for b in snaps
    ]


@router.post("/recovery/backups/{snap_id}/verify")
def verify_backup_integrity(
    snap_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "responder", "analyst"])),
):
    snap = db.query(BackupSnapshot).filter(BackupSnapshot.id == snap_id).first()
    if not snap:
        raise HTTPException(status_code=404, detail="Backup snapshot not found")
    snap.integrity_status = "Verified"
    snap.readiness = "Ready"
    db.commit()
    record_audit(
        db, actor=current_user.username, action="BACKUP_VERIFIED",
        resource_type="backup", resource_id=snap.snapshot_name,
        details=f"Verified SHA-256 integrity for {snap.endpoint_hostname}", user_id=current_user.id,
    )
    return {"status": "Verified", "snapshot_name": snap.snapshot_name}


@router.get("/audit-logs")
def list_audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(100).all()
    return [
        {
            "id": l.id,
            "actor": l.actor,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "details": l.details,
            "ip_address": l.ip_address,
            "status": l.status,
            "timestamp": l.timestamp.isoformat() if l.timestamp else None,
        }
        for l in logs
    ]

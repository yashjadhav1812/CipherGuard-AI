from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from auth import get_current_user
from database import get_db
from ml.host_telemetry import collect_live_host_radar_signals
from models import (
    Endpoint, ThreatDetection, BehavioralEvent, Incident,
    QuarantinedFile, FileScan, Notification, User
)

router = APIRouter(prefix="/api", tags=["Dashboard & Radar"])


@router.get("/dashboard/overview")
def get_overview(
    days: int = Query(default=7, ge=1, le=90),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    detections = db.query(ThreatDetection).order_by(ThreatDetection.detected_at.desc()).all()
    endpoints = db.query(Endpoint).all()
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    quarantined = db.query(QuarantinedFile).filter(QuarantinedFile.status == "Quarantined").all()
    scans = db.query(FileScan).order_by(FileScan.created_at.desc()).all()

    total_alerts = len(detections)
    protected_endpoints = len(endpoints)
    critical_incidents = sum(1 for i in incidents if i.severity in ("Critical", "High") and i.status != "Resolved")
    suspicious_processes = sum(e.suspicious_processes for e in endpoints)

    # Severity distribution
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Safe": 0}
    for d in detections:
        if d.severity in sev_counts:
            sev_counts[d.severity] += 1
    safe_endpoints = sum(1 for e in endpoints if e.health_status == "healthy")
    sev_counts["Safe"] += safe_endpoints

    # Active Incident Timeline (prefer top active incident, fallback to recent detections)
    active_inc = incidents[0] if incidents else None
    timeline_events = []
    if active_inc and active_inc.timeline:
        for idx, ev in enumerate(active_inc.timeline):
            timeline_events.append({
                "id": idx + 1,
                "time": ev.get("time", "00:00"),
                "title": ev.get("event", ""),
                "severity": ev.get("severity", "Medium"),
                "incident_code": active_inc.incident_code,
            })
    else:
        for idx, d in enumerate(detections[:5]):
            timeline_events.append({
                "id": d.id,
                "time": d.detected_at.strftime("%H:%M") if d.detected_at else "00:00",
                "title": d.title,
                "severity": d.severity,
                "incident_code": "LIVE-FEED",
            })

    # Threat Activity & Vulnerability Trends (hourly/daily buckets from actual detections + scans)
    now = datetime.now(timezone.utc)
    trend_labels = []
    threat_series = []
    scan_series = []
    for i in range(7, -1, -1):
        slot_end = now - timedelta(hours=i * 2)
        slot_start = slot_end - timedelta(hours=2)
        trend_labels.append(slot_end.strftime("%H:%M"))
        d_count = sum(
            1 for d in detections
            if d.detected_at and slot_start <= d.detected_at.replace(tzinfo=timezone.utc) <= slot_end
        )
        s_count = sum(
            1 for s in scans
            if s.created_at and slot_start <= s.created_at.replace(tzinfo=timezone.utc) <= slot_end
        )
        threat_series.append(d_count)
        scan_series.append(s_count)

    # Monthly/category bar summary derived from detections + behavioral events
    beh_events = db.query(BehavioralEvent).order_by(BehavioralEvent.timestamp.desc()).limit(10).all()
    bar_series = [
        {"label": "Mon", "value": max(1, sum(1 for d in detections if d.severity == "Low"))},
        {"label": "Tue", "value": max(1, sum(1 for d in detections if d.severity == "Medium"))},
        {"label": "Wed", "value": max(1, sum(1 for d in detections if d.severity == "High"))},
        {"label": "Thu", "value": max(2, sum(1 for d in detections if d.severity == "Critical") + len(quarantined)), "highlight": True},
        {"label": "Fri", "value": max(1, len(scans))},
        {"label": "Sat", "value": max(1, len(incidents))},
    ]

    # Security Posture Score (0-100)
    avg_risk = sum(e.risk_score for e in endpoints) / max(1, len(endpoints))
    posture_score = round(max(10.0, 100.0 - avg_risk * 0.75), 1)

    ai_summary = (
        f"Monitoring {protected_endpoints} endpoints ({sum(1 for e in endpoints if e.is_demo)} demo telemetry). "
        f"Highest risk host is {max(endpoints, key=lambda x: x.risk_score).hostname if endpoints else 'N/A'} "
        f"with {critical_incidents} open high/critical incidents and {len(quarantined)} quarantined artifacts."
    )

    return {
        "demo_mode_active": any(e.is_demo for e in endpoints),
        "posture_score": posture_score,
        "metrics": {
            "total_alerts": total_alerts,
            "protected_endpoints": protected_endpoints,
            "critical_incidents": critical_incidents,
            "suspicious_processes": suspicious_processes,
            "files_quarantined": len(quarantined),
            "total_scans": len(scans),
        },
        "active_incident_target": active_inc.endpoint.hostname if (active_inc and active_inc.endpoint) else "SOC-Cluster",
        "timeline": timeline_events,
        "trends": {
            "labels": trend_labels,
            "threats": threat_series,
            "scans": scan_series,
        },
        "severity_distribution": sev_counts,
        "bar_series": bar_series,
        "ai_summary": ai_summary,
        "recent_events": [
            {
                "id": d.id,
                "title": d.title,
                "severity": d.severity,
                "source_type": d.source_type,
                "evidence_tier": d.evidence_tier,
                "process_name": d.process_name,
                "mitre_technique": d.mitre_technique,
                "confidence": d.confidence,
                "risk_score": d.risk_score,
                "status": d.status,
                "is_demo": d.is_demo,
                "detected_at": d.detected_at.isoformat() if d.detected_at else None,
            }
            for d in detections[:12]
        ],
    }


@router.get("/dashboard/radar")
def get_threat_radar(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Real non-demo detections from user scans / behavioral ingestion
    real_detections = (
        db.query(ThreatDetection)
        .filter(ThreatDetection.is_demo == False)  # noqa: E712
        .order_by(ThreatDetection.detected_at.desc())
        .limit(12)
        .all()
    )
    endpoints = db.query(Endpoint).all()
    ep_map = {e.id: e for e in endpoints}

    blips = []
    for idx, d in enumerate(real_detections):
        ep = ep_map.get(d.endpoint_id)
        angle = (d.id * 53 + idx * 31) % 360
        distance = round(max(0.15, min(0.92, 1.0 - (d.risk_score / 110.0))), 2)
        blips.append({
            "id": d.id,
            "title": d.title,
            "severity": d.severity,
            "risk_score": d.risk_score,
            "confidence": d.confidence,
            "endpoint": ep.hostname if ep else "Local Host",
            "process_name": d.process_name,
            "mitre_technique": d.mitre_technique,
            "source_type": d.source_type,
            "is_demo": False,
            "angle": angle,
            "distance": distance,
            "detected_at": d.detected_at.isoformat() if d.detected_at else None,
        })

    # Real-time live host OS processes, network sockets, and recent file entropy
    live_signals = collect_live_host_radar_signals(max_items=max(12, 22 - len(blips)))
    blips.extend(live_signals)

    import socket, platform
    return {
        "blips": blips,
        "has_demo_data": False,
        "total_active": len(blips),
        "telemetry_meta": {
            "hostname": socket.gethostname(),
            "os": platform.system(),
            "live_processes": sum(1 for b in live_signals if b["source_type"] == "live_os_process"),
            "live_sockets": sum(1 for b in live_signals if b["source_type"] == "live_os_network"),
            "live_files": sum(1 for b in live_signals if b["source_type"] == "live_fs_entropy"),
            "polled_at": datetime.now(timezone.utc).isoformat(),
        },
    }


@router.get("/notifications")
def get_notifications(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items = db.query(Notification).order_by(Notification.created_at.desc()).limit(20).all()
    return {
        "unread_count": sum(1 for n in items if not n.is_read),
        "items": [
            {
                "id": n.id,
                "title": n.title,
                "message": n.message,
                "severity": n.severity,
                "is_read": n.is_read,
                "link_module": n.link_module,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in items
        ],
    }


@router.post("/notifications/{notif_id}/read")
def mark_notification_read(
    notif_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    n = db.query(Notification).filter(Notification.id == notif_id).first()
    if n:
        n.is_read = True
        db.commit()
    return {"status": "ok"}


@router.post("/notifications/clear")
def clear_all_notifications(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    db.query(Notification).delete()
    db.commit()
    return {"status": "cleared", "unread_count": 0}


@router.get("/search")
def global_search(
    q: str = Query(..., min_length=1, max_length=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    term = f"%{q.strip()}%"
    endpoints = db.query(Endpoint).filter(Endpoint.hostname.ilike(term) | Endpoint.ip_address.ilike(term)).limit(5).all()
    detections = db.query(ThreatDetection).filter(ThreatDetection.title.ilike(term) | ThreatDetection.process_name.ilike(term)).limit(5).all()
    incidents = db.query(Incident).filter(Incident.title.ilike(term) | Incident.incident_code.ilike(term)).limit(5).all()
    scans = db.query(FileScan).filter(FileScan.filename.ilike(term) | FileScan.sha256.ilike(term)).limit(5).all()

    return {
        "endpoints": [{"id": e.id, "label": e.hostname, "sub": e.ip_address, "module": "endpoints"} for e in endpoints],
        "detections": [{"id": d.id, "label": d.title, "sub": d.severity, "module": "behavioral-analysis"} for d in detections],
        "incidents": [{"id": i.id, "label": f"{i.incident_code}: {i.title}", "sub": i.status, "module": "incidents"} for i in incidents],
        "scans": [{"id": s.id, "label": s.filename, "sub": s.classification, "module": "file-scanner"} for s in scans],
    }

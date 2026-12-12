import json
from typing import List
from fastapi import APIRouter, Depends, File, UploadFile, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from auth import get_current_user, record_audit
from config import MAX_UPLOAD_SIZE_BYTES
from database import get_db
from ml.file_analyzer import analyze_file_bytes
from ml.pipeline import ml_pipeline
from models import FileScan, FileMetadata, ThreatDetection, User
from ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["File Scanner"])


@router.post("/scanner/upload")
async def scan_uploaded_files(
    files: List[UploadFile] = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not files:
        raise HTTPException(status_code=400, detail="No files provided")

    results = []
    for upload in files[:10]:
        content = await upload.read()
        if len(content) > MAX_UPLOAD_SIZE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File {upload.filename} exceeds maximum size limit ({MAX_UPLOAD_SIZE_BYTES // (1024*1024)} MB)",
            )

        static_res = analyze_file_bytes(upload.filename or "upload.bin", content)
        ml_res = ml_pipeline.classify_file(static_res["features"])

        scan = FileScan(
            filename=static_res["filename"],
            sha256=static_res["sha256"],
            file_size=static_res["file_size"],
            extension=static_res["extension"],
            mime_type=upload.content_type or "application/octet-stream",
            entropy=static_res["entropy"],
            classification=ml_res["classification"],
            confidence=ml_res["confidence"],
            risk_score=ml_res["risk_score"],
            indicators=static_res["indicators"],
            shap_explanation=ml_res["feature_contributions"],
            is_pe=static_res["is_pe"],
            scanned_by=current_user.username,
        )
        db.add(scan)
        db.flush()

        meta = FileMetadata(
            scan_id=scan.id,
            md5=static_res["md5"],
            sha1=static_res["sha1"],
            pe_sections=static_res["pe_info"]["pe_sections"],
            pe_imports_count=static_res["pe_info"]["pe_imports_count"],
            pe_machine=static_res["pe_info"]["pe_machine"],
            pe_timestamp=static_res["pe_info"]["pe_timestamp"],
            printable_strings_ratio=static_res["printable_strings_ratio"],
            byte_histogram=static_res["byte_histogram"],
        )
        db.add(meta)

        if ml_res["classification"] in ("Suspicious", "Malicious"):
            sev = "Critical" if ml_res["risk_score"] >= 75 else "High"
            det = ThreatDetection(
                title=f"Static ML Flagged File: {static_res['filename']}",
                description="; ".join(static_res["indicators"]) or "Elevated ML risk score from static analysis",
                severity=sev,
                source_type="file_scan",
                evidence_tier="inferred" if ml_res["classification"] == "Suspicious" else "confirmed",
                process_name="FileScanner",
                mitre_technique="T1027 - Obfuscated Files or Information",
                confidence=ml_res["confidence"],
                risk_score=ml_res["risk_score"],
                status="active",
                is_demo=False,
            )
            db.add(det)

        db.commit()
        record_audit(
            db,
            actor=current_user.username,
            action="FILE_SCANNED",
            resource_type="file_scan",
            resource_id=str(scan.id),
            details=f"Scanned {scan.filename} -> {scan.classification} ({scan.confidence}% confidence)",
            user_id=current_user.id,
        )

        item = {
            "id": scan.id,
            "filename": scan.filename,
            "sha256": scan.sha256,
            "md5": meta.md5,
            "file_size": scan.file_size,
            "extension": scan.extension,
            "entropy": scan.entropy,
            "classification": scan.classification,
            "confidence": scan.confidence,
            "risk_score": scan.risk_score,
            "is_pe": scan.is_pe,
            "pe_machine": meta.pe_machine,
            "pe_sections": meta.pe_sections,
            "indicators": scan.indicators,
            "feature_contributions": scan.shap_explanation,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
        }
        results.append(item)
        await ws_manager.broadcast("file_scanned", item)

    return {"scans": results}


@router.get("/scanner/history")
def list_scan_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scans = db.query(FileScan).order_by(FileScan.created_at.desc()).limit(50).all()
    return [
        {
            "id": s.id,
            "filename": s.filename,
            "sha256": s.sha256,
            "file_size": s.file_size,
            "extension": s.extension,
            "entropy": s.entropy,
            "classification": s.classification,
            "confidence": s.confidence,
            "risk_score": s.risk_score,
            "is_pe": s.is_pe,
            "indicators": s.indicators,
            "feature_contributions": s.shap_explanation,
            "scanned_by": s.scanned_by,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in scans
    ]


@router.post("/scanner/clear")
def clear_scan_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    db.query(FileMetadata).delete()
    db.query(FileScan).delete()
    db.commit()
    return {"status": "cleared"}


@router.get("/scanner/{scan_id}/report")
def download_scan_report(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(FileScan).filter(FileScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found")
    report = {
        "platform": "CipherGuard AI — Static File Analysis Report",
        "scan_id": scan.id,
        "filename": scan.filename,
        "sha256": scan.sha256,
        "file_size_bytes": scan.file_size,
        "shannon_entropy": scan.entropy,
        "classification": scan.classification,
        "confidence_percent": scan.confidence,
        "risk_score": scan.risk_score,
        "is_pe_executable": scan.is_pe,
        "indicators": scan.indicators,
        "feature_contributions": scan.shap_explanation,
        "scanned_by": scan.scanned_by,
        "scanned_at": scan.created_at.isoformat() if scan.created_at else None,
    }
    return Response(
        content=json.dumps(report, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="scan_report_{scan.id}.json"'},
    )

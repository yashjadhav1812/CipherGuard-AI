from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime, Text, ForeignKey, JSON
)
from sqlalchemy.orm import relationship
from database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False, index=True)  # admin, analyst, responder, viewer
    description = Column(String(255), default="")
    permissions = Column(JSON, default=list)
    users = relationship("User", back_populates="role")


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(120), unique=True, nullable=False)
    full_name = Column(String(120), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    is_active = Column(Boolean, default=True)
    last_login = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    role = relationship("Role", back_populates="users")
    audit_logs = relationship("AuditLog", back_populates="user")


class Endpoint(Base):
    __tablename__ = "endpoints"
    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(128), unique=True, nullable=False, index=True)
    ip_address = Column(String(45), nullable=False)
    os_name = Column(String(100), nullable=False)
    os_version = Column(String(64), default="")
    agent_version = Column(String(32), default="2.4.1")
    agent_status = Column(String(32), default="online")  # online, isolated, offline, degraded
    health_status = Column(String(32), default="healthy")  # healthy, warning, critical, isolated
    risk_score = Column(Float, default=12.0)
    suspicious_processes = Column(Integer, default=0)
    department = Column(String(64), default="Enterprise")
    is_isolated = Column(Boolean, default=False)
    is_demo = Column(Boolean, default=True)
    last_activity = Column(DateTime, default=utcnow)
    created_at = Column(DateTime, default=utcnow)

    behavioral_events = relationship("BehavioralEvent", back_populates="endpoint")
    detections = relationship("ThreatDetection", back_populates="endpoint")
    incidents = relationship("Incident", back_populates="endpoint")


class FileScan(Base):
    __tablename__ = "file_scans"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    file_size = Column(Integer, nullable=False)
    extension = Column(String(32), default="")
    mime_type = Column(String(128), default="application/octet-stream")
    entropy = Column(Float, default=0.0)
    classification = Column(String(32), default="Safe")  # Safe, Suspicious, Malicious
    confidence = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)
    indicators = Column(JSON, default=list)
    shap_explanation = Column(JSON, default=list)
    is_pe = Column(Boolean, default=False)
    scanned_by = Column(String(64), default="system")
    created_at = Column(DateTime, default=utcnow)

    metadata_record = relationship("FileMetadata", back_populates="scan", uselist=False)


class FileMetadata(Base):
    __tablename__ = "file_metadata"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("file_scans.id"), nullable=False)
    md5 = Column(String(32), default="")
    sha1 = Column(String(40), default="")
    pe_sections = Column(JSON, default=list)
    pe_imports_count = Column(Integer, default=0)
    pe_machine = Column(String(64), default="")
    pe_timestamp = Column(String(64), default="")
    printable_strings_ratio = Column(Float, default=0.0)
    byte_histogram = Column(JSON, default=list)

    scan = relationship("FileScan", back_populates="metadata_record")


class ThreatDetection(Base):
    __tablename__ = "threat_detections"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, default="")
    severity = Column(String(20), nullable=False, index=True)  # Critical, High, Medium, Low, Safe
    source_type = Column(String(32), default="behavioral")  # file_scan, behavioral, early_warning, simulation
    evidence_tier = Column(String(32), default="inferred")  # observed, inferred, confirmed
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=True)
    process_name = Column(String(128), default="")
    mitre_technique = Column(String(64), default="")
    confidence = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)
    status = Column(String(32), default="active")  # active, investigating, contained, resolved
    is_demo = Column(Boolean, default=True)
    detected_at = Column(DateTime, default=utcnow, index=True)

    endpoint = relationship("Endpoint", back_populates="detections")


class BehavioralEvent(Base):
    __tablename__ = "behavioral_events"
    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=True)
    event_type = Column(String(64), nullable=False, index=True)
    # e.g., mass_file_modify, mass_rename, high_entropy_write, shadow_copy_tamper, suspicious_process
    evidence_tier = Column(String(32), default="observed")  # observed, inferred, confirmed
    severity = Column(String(20), default="Medium")
    process_name = Column(String(128), default="")
    parent_process = Column(String(128), default="")
    command_line = Column(Text, default="")
    target_path = Column(String(512), default="")
    files_affected = Column(Integer, default=0)
    entropy_delta = Column(Float, default=0.0)
    anomaly_score = Column(Float, default=0.0)
    details = Column(JSON, default=dict)
    is_demo = Column(Boolean, default=True)
    timestamp = Column(DateTime, default=utcnow, index=True)

    endpoint = relationship("Endpoint", back_populates="behavioral_events")


class AIPrediction(Base):
    __tablename__ = "ai_predictions"
    id = Column(Integer, primary_key=True, index=True)
    target_type = Column(String(32), nullable=False)  # endpoint, file, process
    target_name = Column(String(255), nullable=False)
    model_name = Column(String(64), default="CipherGuard-Ensemble-v2")
    risk_level = Column(String(20), nullable=False)  # Safe, Low, Medium, High, Critical
    risk_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    feature_importance = Column(JSON, default=list)
    behavioral_evidence = Column(JSON, default=list)
    limitations_note = Column(Text, default="Predictive scores indicate elevated behavioral similarity to ransomware patterns and do not constitute deterministic proof.")
    recommended_actions = Column(JSON, default=list)
    created_at = Column(DateTime, default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    severity = Column(String(20), nullable=False)
    status = Column(String(32), default="Open")  # Open, Investigating, Contained, Resolved
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=True)
    assigned_to = Column(String(64), default="Unassigned")
    evidence = Column(JSON, default=list)
    attack_story = Column(Text, default="")
    recommendations = Column(JSON, default=list)
    timeline = Column(JSON, default=list)
    requires_approval = Column(Boolean, default=True)
    is_demo = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    endpoint = relationship("Endpoint", back_populates="incidents")


class QuarantinedFile(Base):
    __tablename__ = "quarantined_files"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    original_path = Column(String(512), nullable=False)
    quarantine_path = Column(String(512), nullable=False)
    sha256 = Column(String(64), nullable=False)
    file_size = Column(Integer, default=0)
    detection_reason = Column(String(255), nullable=False)
    severity = Column(String(20), default="High")
    status = Column(String(32), default="Quarantined")  # Quarantined, Restored, Purged
    quarantined_by = Column(String(64), default="system")
    approved_by = Column(String(64), nullable=True)
    quarantined_at = Column(DateTime, default=utcnow)


class Simulation(Base):
    __tablename__ = "simulations"
    id = Column(Integer, primary_key=True, index=True)
    scenario_key = Column(String(64), nullable=False)
    scenario_name = Column(String(128), nullable=False)
    status = Column(String(32), default="completed")  # running, completed, stopped
    sandbox_dir = Column(String(512), nullable=False)
    events_generated = Column(Integer, default=0)
    peak_risk_score = Column(Float, default=0.0)
    contained = Column(Boolean, default=False)
    started_by = Column(String(64), default="analyst")
    started_at = Column(DateTime, default=utcnow)
    completed_at = Column(DateTime, nullable=True)

    events = relationship("SimulationEvent", back_populates="simulation", cascade="all, delete-orphan")


class SimulationEvent(Base):
    __tablename__ = "simulation_events"
    id = Column(Integer, primary_key=True, index=True)
    simulation_id = Column(Integer, ForeignKey("simulations.id"), nullable=False)
    step_number = Column(Integer, default=1)
    event_type = Column(String(64), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), default="Medium")
    risk_score = Column(Float, default=0.0)
    mitre_id = Column(String(32), default="")
    timestamp = Column(DateTime, default=utcnow)

    simulation = relationship("Simulation", back_populates="events")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    actor = Column(String(64), nullable=False)
    action = Column(String(128), nullable=False, index=True)
    resource_type = Column(String(64), default="system")
    resource_id = Column(String(64), default="")
    details = Column(Text, default="")
    ip_address = Column(String(45), default="127.0.0.1")
    status = Column(String(32), default="success")
    timestamp = Column(DateTime, default=utcnow, index=True)

    user = relationship("User", back_populates="audit_logs")


class SecurityReport(Base):
    __tablename__ = "security_reports"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    report_type = Column(String(64), nullable=False)
    format = Column(String(16), default="PDF")
    generated_by = Column(String(64), default="system")
    summary = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow)


class ModelVersion(Base):
    __tablename__ = "model_versions"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    algorithm = Column(String(64), nullable=False)
    version = Column(String(32), nullable=False)
    dataset_source = Column(String(128), nullable=False)
    is_active = Column(Boolean, default=True)
    metrics = Column(JSON, default=dict)
    confusion_matrix = Column(JSON, default=list)
    trained_at = Column(DateTime, default=utcnow)


class Notification(Base):
    __tablename__ = "notifications"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(20), default="Medium")
    is_read = Column(Boolean, default=False)
    link_module = Column(String(64), default="overview")
    created_at = Column(DateTime, default=utcnow)


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(32), unique=True, nullable=False)
    name = Column(String(128), nullable=False)
    description = Column(Text, default="")
    category = Column(String(64), default="behavioral")
    severity = Column(String(20), default="High")
    threshold = Column(Float, default=10.0)
    enabled = Column(Boolean, default=True)
    mitre_technique = Column(String(64), default="")


class BackupSnapshot(Base):
    __tablename__ = "backup_snapshots"
    id = Column(Integer, primary_key=True, index=True)
    snapshot_name = Column(String(128), nullable=False)
    endpoint_hostname = Column(String(128), nullable=False)
    size_gb = Column(Float, default=12.4)
    integrity_hash = Column(String(64), nullable=False)
    integrity_status = Column(String(32), default="Verified")  # Verified, Unverified, Compromised
    readiness = Column(String(32), default="Ready")
    created_at = Column(DateTime, default=utcnow)

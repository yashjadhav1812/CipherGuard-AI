# CipherGuard AI — System Architecture

## 1. Overview
CipherGuard AI follows a clean, modular architecture using Python (FastAPI + SQLAlchemy + Scikit-learn) for the backend/ML engine and standard HTML/CSS/JavaScript for the Dark SOC Command Center frontend.

## 2. Backend & ML Pipeline
- **`app.py`**: FastAPI application, security headers middleware, CORS, WebSocket telemetry hub (`/ws/telemetry`), and static asset serving.
- **`models.py` & `database.py`**: 17 SQLAlchemy ORM models covering Users, Roles, Endpoints, FileScans, FileMetadata, ThreatDetections, BehavioralEvents, AIPredictions, Incidents, QuarantinedFiles, Simulations, SimulationEvents, AuditLogs, SecurityReports, ModelVersions, Notifications, DetectionRules, and BackupSnapshots.
- **`ml/file_analyzer.py`**: Safe, non-executing static file analysis (SHA-256/MD5/SHA-1, Shannon entropy, byte histogram, pure-Python PE header/section parser, ransomware string indicators).
- **`ml/pipeline.py`**: Stratified 80/20 train/test evaluation across Random Forest, Gradient Boosting, and Logistic Regression on EMBER-aligned static features, plus IsolationForest behavioral anomaly detection and per-sample feature contribution scoring.
- **`ml/behavioral_engine.py`**: Predictive early-warning assessment and Attack Story generator separating verified evidence from AI-generated interpretations.

## 3. Security Controls
- JWT HS256 bearer authentication + PBKDF2-HMAC-SHA256 (200k iterations) password hashing.
- Role-Based Access Control (`admin`, `analyst`, `responder`, `viewer`).
- Explicit human approval required for endpoint isolation, incident containment/resolution, and quarantine restoration/purge.
- Attack Simulation Lab executes strictly inside an isolated temporary directory (`data/simulation_sandbox/`) using harmless dummy files and cleans up immediately.

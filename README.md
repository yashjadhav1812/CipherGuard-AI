# 🛡️ CipherGuard AI

**Predict. Detect. Contain. Protect.**

CipherGuard AI is an AI-powered ransomware detection, behavioral analysis, early-warning, and Security Operations Center (SOC) incident response platform. It combines static ML file classification, live host OS telemetry, predictive early-warning scoring, safe attack simulation, and an LLM-powered SOC AI assistant inside a dark teal SOC interface.

---

## ✨ Key Capabilities

### 🔍 Detection & Early Warning
- 🏠 **Home Command Center:** Security posture score, live threat activity trends, severity distribution, horizontal incident timeline, and real-time WebSocket updates.
- 📡 **AI Threat Radar:** Start / Pause / Stop live radar polling real host OS processes (`ps`), active listening TCP sockets (`lsof`), recent local file entropy checks, and non-demo scan detections.
- 📂 **Intelligent File Scanner:** Drag-and-drop multi-file static analysis (up to 25 MB; uploaded files are never executed) computing SHA-256/MD5/SHA-1 hashes, Shannon entropy, PE header metadata, and ML feature contributions with downloadable JSON reports.
- 📊 **Behavioral Analysis Engine:** Monitors file modification bursts, renaming patterns, entropy spikes, command-line anomalies, and backup/shadow-copy tampering across **Observed**, **Inferred**, and **Confirmed** evidence tiers.
- ⚡ **Predictive Early-Warning Engine:** Multi-signal anomaly scoring (`Safe` → `Low` → `Medium` → `High` → `Critical`) with transparent reasoning and model confidence.
- 🧠 **Explainable AI Intelligence:** Offline ML model comparison (Random Forest, Gradient Boosting, Logistic Regression, Isolation Forest) and global/per-scan feature importance.

### 🧪 Threat Ops & Simulation
- 🧬 **Ransomware Family Intelligence:** Curated reference profiles (e.g., WannaCry, LockBit, Ryuk, REvil, Conti, BlackCat) mapped to MITRE ATT&CK® techniques.
- 🧫 **Attack Simulation Lab:** 6 harmless, sandboxed scenarios executed strictly inside `data/simulation_sandbox/` on synthetic dummy files with automatic cleanup.
- 🌐 **Digital Twin Visualization:** Interactive topology graph linking the SOC core, endpoints, processes, and target resources.
- ⏯️ **Threat Replay Engine:** Step-by-step incident playback with Start / Pause / Stop / Speed controls (`0.5x`–`4x`) and 5 detection engine cards.

### 🚨 Response, Governance & AI Assistant
- 🔒 **Incident Management, Quarantine & Recovery Center:** Full incident lifecycle, backup snapshot verification, and **human-in-the-loop approval** required for endpoint isolation, incident containment/resolution, and quarantine restore/purge.
- 🤖 **Floating CipherGuard AI Agent:** Bottom-right AI assistant connected to **Google Gemini** (`GEMINI_API_KEY`) or **OpenAI** (`OPENAI_API_KEY`), with automatic fallback to live database telemetry synthesis.
- 🔐 **Authentication & RBAC:** JWT (`HS256`) + `PBKDF2-HMAC-SHA256` authentication, user registration (`/api/auth/register`), optional Google OAuth 2.0 (`/api/auth/google/login`), role-based access control, immutable audit logs, and browser-style tabbed **System Settings**.

---

## 🧰 Tech Stack

- **Backend:** Python 3.13+, FastAPI, Uvicorn, SQLAlchemy, Pydantic v2, PyJWT, WebSockets, `httpx`
- **Machine Learning:** Scikit-learn, NumPy, Pandas, Joblib
- **Database:** SQLite (`data/cipherguard.db` by default; PostgreSQL-ready via `DATABASE_URL`)
- **Frontend:** Vanilla HTML5, CSS3, JavaScript, SVG Charts, Lucide Icons

---

## 📁 Project Structure

```text
cipherguard-ai/
├── app.py                  # FastAPI entry point, static mount & WebSocket route
├── config.py               # Environment & directory configuration
├── database.py             # SQLAlchemy engine & session setup
├── models.py               # ORM models (17 tables)
├── schemas.py              # Pydantic v2 request/response schemas
├── auth.py                 # PBKDF2 hashing, JWT auth, RBAC & audit logging
├── seed.py                 # Initial roles, users, rules & demo telemetry seeding
├── ws_manager.py           # WebSocket broadcast manager
├── ml/
│   ├── file_analyzer.py    # Safe static binary/entropy/PE parser
│   ├── pipeline.py         # ML ensemble training, inference & feature contributions
│   ├── behavioral_engine.py# Early-warning scoring & attack story generator
│   └── host_telemetry.py   # Live OS process, socket & filesystem entropy collector
├── routes/
│   ├── auth_routes.py      # Login, register, Google OAuth & user management
│   ├── dashboard_routes.py # Overview, live Threat Radar, notifications & search
│   ├── endpoint_routes.py  # Endpoint inventory, detail & human-approved isolation
│   ├── scanner_routes.py   # Multi-file upload, static scan & JSON reports
│   ├── detection_routes.py # Behavioral events, rules, early-warning & AI metrics
│   ├── intel_routes.py     # Ransomware families, Digital Twin & Threat Replay
│   ├── simulation_routes.py# Isolated attack simulation scenarios
│   ├── response_routes.py  # Incidents, quarantine, backups, reports & audit logs
│   └── copilot_routes.py   # Gemini / OpenAI LLM assistant + local fallback
├── static/
│   ├── index.html          # Split auth view & SOC Command Center shell
│   ├── img/logo.png        # Brand logo & favicon
│   ├── css/                # styles.css, modules.css
│   └── js/                 # api.js, charts.js, app.js & module renderers
├── tests/
│   └── test_api.py         # End-to-end API & RBAC test suite
├── Dockerfile
└── docker-compose.yml
```

---

## 🚀 Quick Start

### 1️⃣ Install Dependencies
```bash
pip install -r requirements.txt
```

### 2️⃣ Configure Environment (Optional)
```bash
cp .env.example .env
```
Edit `.env` to enable optional integrations:
- 🤖 **Real LLM AI Assistant:** Set `GEMINI_API_KEY` (or `OPENAI_API_KEY`) and `LLM_MODEL`.
- 🔑 **Google OAuth 2.0:** Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` (when blank in development, a local Google Sign-In modal is available).

### 3️⃣ Run the Server
```bash
python3 -m uvicorn app:app --host 0.0.0.0 --port 8000 --reload
```
Open **http://localhost:8000** in your browser. Interactive Swagger API docs are available at **http://localhost:8000/docs**.

### 👤 Demo Accounts
| Role | Username | Password |
| :--- | :--- | :--- |
| 🛡️ **Admin** | `admin` | `CipherGuard#2026` |
| 🔍 **Analyst** | `analyst` | `Analyst#2026` |
| 🚨 **Responder** | `responder` | `Responder#2026` |

---

## 🧪 Running Tests

```bash
python3 -m pytest tests/ -v
```

---

## 🐳 Docker Deployment

```bash
docker compose up --build
```

---

<div align="center">
  
**Developed with ❤️ By Yash Jadhav**

⭐ If you find this project interesting, consider giving it a star!

</div>

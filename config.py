import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Load .env automatically if present (without overriding existing OS env vars)
_env_path = BASE_DIR / ".env"
if _env_path.is_file():
    for _line in _env_path.read_text(encoding="utf-8").splitlines():
        _line = _line.strip()
        if not _line or _line.startswith("#") or "=" not in _line:
            continue
        _k, _v = _line.split("=", 1)
        _k = _k.strip()
        _v = _v.strip().strip('"').strip("'")
        if _k:
            os.environ[_k] = _v
# Vercel serverless functions mount the application bundle read-only. Use /tmp there;
# it is writable for the lifetime of an instance, but is not persistent storage.
if os.getenv("VERCEL") == "1":
    DATA_DIR = Path(os.getenv("CIPHERGUARD_DATA_DIR", "/tmp/cipherguard-data"))
else:
    DATA_DIR = Path(os.getenv("CIPHERGUARD_DATA_DIR", str(BASE_DIR / "data")))
UPLOAD_DIR = DATA_DIR / "uploads"
QUARANTINE_DIR = DATA_DIR / "quarantine"
SIMULATION_DIR = DATA_DIR / "simulation_sandbox"
MODEL_DIR = DATA_DIR / "models"

for d in (DATA_DIR, UPLOAD_DIR, QUARANTINE_DIR, SIMULATION_DIR, MODEL_DIR):
    d.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'cipherguard.db'}")
SECRET_KEY = os.getenv("CIPHERGUARD_SECRET_KEY", "cipherguard-dev-secret-change-in-production-2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "480"))
MAX_UPLOAD_SIZE_BYTES = int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(25 * 1024 * 1024)))  # 25 MB
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if o.strip()]
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")

# Real LLM Agent Configuration (set in .env or environment)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
LLM_MODEL = os.getenv("LLM_MODEL", "gemini-2.0-flash").strip()

# Google OAuth 2.0 Configuration (optional — set in .env)
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/auth/google/callback").strip()


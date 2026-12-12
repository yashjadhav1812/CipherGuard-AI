from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from config import CORS_ORIGINS
from database import Base, engine, SessionLocal
from seed import seed_database
from ws_manager import ws_manager
from routes import (
    auth_routes,
    dashboard_routes,
    endpoint_routes,
    scanner_routes,
    detection_routes,
    intel_routes,
    simulation_routes,
    response_routes,
    copilot_routes,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="CipherGuard AI — Ransomware Detection & Early-Warning Platform",
    description="AI-Powered Ransomware Detection, Behavioral Analysis, Early-Warning & SOC Response API",
    version="2.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# Register API Routers
app.include_router(auth_routes.router)
app.include_router(dashboard_routes.router)
app.include_router(endpoint_routes.router)
app.include_router(scanner_routes.router)
app.include_router(detection_routes.router)
app.include_router(intel_routes.router)
app.include_router(simulation_routes.router)
app.include_router(response_routes.router)
app.include_router(copilot_routes.router)


@app.get("/api/health")
def health_check():
    return {"status": "healthy", "service": "CipherGuard AI", "version": "2.1.0"}


@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))

import os
import pytest
from fastapi.testclient import TestClient

from app import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def get_token(client, username, password):
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_health_and_frontend_served(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"

    idx = client.get("/")
    assert idx.status_code == 200
    assert "CipherGuard" in idx.text


def test_auth_required_and_login(client):
    unauth = client.get("/api/dashboard/overview")
    assert unauth.status_code == 401

    token = get_token(client, "admin", "CipherGuard#2026")
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["role"] == "admin"


def test_dashboard_and_radar(client):
    token = get_token(client, "analyst", "Analyst#2026")
    headers = {"Authorization": f"Bearer {token}"}

    ov = client.get("/api/dashboard/overview", headers=headers)
    assert ov.status_code == 200
    data = ov.json()
    assert data["metrics"]["protected_endpoints"] >= 1
    assert "Critical" in data["severity_distribution"]

    radar = client.get("/api/dashboard/radar", headers=headers)
    assert radar.status_code == 200
    assert len(radar.json()["blips"]) >= 1


def test_static_file_scanner_and_ml_classification(client):
    token = get_token(client, "analyst", "Analyst#2026")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Benign text file
    benign_bytes = b"Hello world, this is a normal readable document.\n" * 20
    r1 = client.post(
        "/api/scanner/upload",
        headers=headers,
        files={"files": ("notes.txt", benign_bytes, "text/plain")},
    )
    assert r1.status_code == 200
    s1 = r1.json()["scans"][0]
    assert s1["classification"] == "Safe"
    assert s1["entropy"] < 5.0

    # 2. High-entropy suspicious file with ransomware extension & indicator strings
    susp_bytes = os.urandom(4096) + b"vssadmin delete shadows readme_to_decrypt"
    r2 = client.post(
        "/api/scanner/upload",
        headers=headers,
        files={"files": ("payload.locked", susp_bytes, "application/octet-stream")},
    )
    assert r2.status_code == 200
    s2 = r2.json()["scans"][0]
    assert s2["classification"] in ("Suspicious", "Malicious")
    assert s2["entropy"] > 7.0
    assert len(s2["feature_contributions"]) >= 4


def test_attack_simulation_sandbox_and_cleanup(client):
    token = get_token(client, "analyst", "Analyst#2026")
    headers = {"Authorization": f"Bearer {token}"}

    res = client.post(
        "/api/simulations/run",
        headers=headers,
        json={"scenario_key": "high_entropy"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["peak_risk_score"] >= 70.0
    assert body["measured_sandbox_entropy"] > 6.5
    assert len(body["events"]) >= 3


def test_rbac_and_human_approval_for_isolation(client):
    analyst_token = get_token(client, "analyst", "Analyst#2026")
    responder_token = get_token(client, "responder", "Responder#2026")

    # Analyst cannot isolate endpoints (RBAC)
    r_forbidden = client.post(
        "/api/endpoints/1/isolate",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"isolate": True, "reason": "Test isolation", "approved_by_human": True},
    )
    assert r_forbidden.status_code == 403

    # Responder without human approval checkbox is rejected
    r_no_approval = client.post(
        "/api/endpoints/1/isolate",
        headers={"Authorization": f"Bearer {responder_token}"},
        json={"isolate": True, "reason": "Test isolation", "approved_by_human": False},
    )
    assert r_no_approval.status_code == 400


def test_copilot_and_csv_export(client):
    token = get_token(client, "admin", "CipherGuard#2026")
    headers = {"Authorization": f"Bearer {token}"}

    cop = client.post(
        "/api/copilot/query",
        headers=headers,
        json={"query": "What are today's highest-risk threats?"},
    )
    assert cop.status_code == 200
    assert cop.json()["grounded"] is True
    assert len(cop.json()["sources"]) >= 1

    csv_res = client.get("/api/reports/export?report_type=threats&fmt=csv", headers=headers)
    assert csv_res.status_code == 200
    assert "Severity" in csv_res.text

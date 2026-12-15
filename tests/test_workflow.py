from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from sentinelai.app import create_app
from sentinelai.config import Settings
from sentinelai.db import Database


def client(tmp_path):
    app = create_app(Settings(db_path=str(tmp_path / "db.sqlite"), token_secret="test-secret", allow_bootstrap=True), Database(str(tmp_path / "db.sqlite")))
    c = TestClient(app)
    c.post("/api/v1/auth/bootstrap", json={"username": "admin", "password": "a-strong-test-password"})
    token = c.post("/api/v1/auth/login", json={"username": "admin", "password": "a-strong-test-password"}).json()["access_token"]
    return c, {"Authorization": f"Bearer {token}"}


def event(index=0):
    return {"event_type": "auth_failure", "timestamp": (datetime.now(UTC) + timedelta(seconds=index)).isoformat(), "source": "identity", "actor": "casey", "asset": "vpn", "ip": "203.0.113.66"}


def test_end_to_end_detection_incident_assistant(tmp_path):
    c, headers = client(tmp_path)
    result = c.post("/api/v1/events/batch", headers=headers, json={"events": [event(i) for i in range(5)]})
    assert result.status_code == 200 and result.json()["accepted"] == 5
    incidents = c.get("/api/v1/incidents", headers=headers).json()
    assert len(incidents) == 1 and incidents[0]["risk_score"] >= 60
    incident = c.get(f"/api/v1/incidents/{incidents[0]['id']}", headers=headers).json()
    assert len(incident["events"]) == 5
    assistant = c.post(f"/api/v1/incidents/{incidents[0]['id']}/assistant", headers=headers, json={"question": "What happened?"})
    assert assistant.json()["mode"] == "deterministic-offline"


def test_dedup_validation_and_authorization(tmp_path):
    c, headers = client(tmp_path)
    payload = event(); assert c.post("/api/v1/events", headers=headers, json=payload).status_code == 201
    assert c.post("/api/v1/events", headers=headers, json=payload).json()["deduplicated"] is True
    assert c.post("/api/v1/events", json=payload).status_code == 401
    payload["timestamp"] = "2026-12-15T09:00:00"; assert c.post("/api/v1/events", headers=headers, json=payload).status_code == 422


def test_rbac_and_intelligence_fixture(tmp_path):
    c, headers = client(tmp_path)
    c.post("/api/v1/users", headers=headers, json={"username": "analyst", "password": "a-strong-test-password", "role": "analyst"})
    token = c.post("/api/v1/auth/login", json={"username": "analyst", "password": "a-strong-test-password"}).json()["access_token"]
    analyst = {"Authorization": f"Bearer {token}"}
    assert c.post("/api/v1/users", headers=analyst, json={"username": "blocked", "password": "a-strong-test-password"}).status_code == 403
    intel = c.get("/api/v1/intelligence/203.0.113.66", headers=analyst).json()
    assert intel["reputation"] == "malicious" and intel["source"] == "offline-fixture"

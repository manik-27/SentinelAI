from __future__ import annotations

import time
import uuid
from collections import defaultdict
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .ai import investigate_with_provider
from .config import Settings
from .db import Database
from .detection import RULES
from .intelligence import enrich
from .schemas import (
    AssistantRequest,
    BatchInput,
    EventInput,
    IncidentUpdate,
    LoginInput,
    NoteInput,
    UserInput,
)
from .security import hash_password, issue_token, read_token, verify_password
from .services import assistant_summary, audit, incident_view, ingest, now


def create_app(settings: Settings | None = None, db: Database | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    db = db or Database(settings.db_path)
    app = FastAPI(title="SentinelAI", version="0.1.0", description="AI-assisted SOC workbench")
    app.state.settings, app.state.db, app.state.rate = settings, db, defaultdict(list)
    static = Path(__file__).resolve().parent.parent / "static"
    app.mount("/static", StaticFiles(directory=static), name="static")

    def actor(request: Request) -> dict:
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authentication required")
        try:
            return read_token(authorization[7:], settings.token_secret)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired session") from exc

    def require_admin(user: dict = Depends(actor)) -> dict:
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Administrator permission required")
        return user

    def rate_limit(request: Request) -> None:
        key = request.client.host if request.client else "unknown"
        current = time.monotonic(); calls = [item for item in app.state.rate[key] if item > current - 60]
        if len(calls) >= 120:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        calls.append(current); app.state.rate[key] = calls

    @app.get("/")
    def dashboard() -> FileResponse:
        return FileResponse(static / "index.html")

    @app.get("/health")
    def health() -> dict: return {"status": "ok", "database": "ready"}

    @app.post("/api/v1/auth/bootstrap", status_code=201)
    def bootstrap(payload: UserInput) -> dict:
        if not settings.allow_bootstrap or db.one("SELECT username FROM users LIMIT 1"):
            raise HTTPException(status_code=403, detail="Bootstrap is disabled")
        db.execute("INSERT INTO users VALUES (?,?,?,?)", (payload.username, hash_password(payload.password), "admin", now()))
        return {"username": payload.username, "role": "admin"}

    @app.post("/api/v1/auth/login")
    def login(payload: LoginInput) -> dict:
        user = db.one("SELECT * FROM users WHERE username=?", (payload.username,))
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        return {"access_token": issue_token(user["username"], user["role"], settings.token_secret, settings.token_ttl_minutes), "token_type": "bearer", "role": user["role"]}

    @app.post("/api/v1/users", status_code=201)
    def create_user(payload: UserInput, user: dict = Depends(require_admin)) -> dict:
        if db.one("SELECT username FROM users WHERE username=?", (payload.username,)):
            raise HTTPException(status_code=409, detail="Username already exists")
        db.execute("INSERT INTO users VALUES (?,?,?,?)", (payload.username, hash_password(payload.password), payload.role, now()))
        audit(db, user["sub"], "user.created", payload.username, {"role": payload.role})
        return {"username": payload.username, "role": payload.role}

    @app.post("/api/v1/events", status_code=201, dependencies=[Depends(rate_limit)])
    def post_event(payload: EventInput, user: dict = Depends(actor)) -> dict:
        event, _ = ingest(db, payload.model_dump(), user["sub"]); return event

    @app.post("/api/v1/events/batch", dependencies=[Depends(rate_limit)])
    def post_batch(payload: BatchInput, user: dict = Depends(actor)) -> dict:
        results = [ingest(db, event.model_dump(), user["sub"])[0] for event in payload.events]
        return {"accepted": sum(not row["deduplicated"] for row in results), "deduplicated": sum(row["deduplicated"] for row in results), "events": results}

    @app.get("/api/v1/events")
    def events(limit: int = 100, event_type: str | None = None, user: dict = Depends(actor)) -> list[dict]:
        limit = min(max(limit, 1), 500)
        return db.many("SELECT * FROM events WHERE (? IS NULL OR event_type=?) ORDER BY timestamp DESC LIMIT ?", (event_type, event_type, limit))

    @app.get("/api/v1/alerts")
    def alerts(user: dict = Depends(actor)) -> list[dict]: return db.many("SELECT * FROM alerts ORDER BY created_at DESC")

    @app.get("/api/v1/incidents")
    def incidents(user: dict = Depends(actor)) -> list[dict]: return db.many("SELECT * FROM incidents ORDER BY updated_at DESC")

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: str, user: dict = Depends(actor)) -> dict:
        incident = incident_view(db, incident_id)
        if not incident: raise HTTPException(status_code=404, detail="Incident not found")
        return incident

    @app.patch("/api/v1/incidents/{incident_id}")
    def update_incident(incident_id: str, payload: IncidentUpdate, user: dict = Depends(actor)) -> dict:
        incident = incident_view(db, incident_id)
        if not incident: raise HTTPException(status_code=404, detail="Incident not found")
        status_value, severity = payload.status or incident["status"], payload.severity or incident["severity"]
        db.execute("UPDATE incidents SET status=?, severity=?, assignee=?, updated_at=? WHERE id=?", (status_value, severity, payload.assignee if payload.assignee is not None else incident["assignee"], now(), incident_id))
        audit(db, user["sub"], "incident.updated", incident_id, payload.model_dump(exclude_none=True))
        return incident_view(db, incident_id)

    @app.post("/api/v1/incidents/{incident_id}/notes", status_code=201)
    def add_note(incident_id: str, payload: NoteInput, user: dict = Depends(actor)) -> dict:
        if not incident_view(db, incident_id): raise HTTPException(status_code=404, detail="Incident not found")
        note = {"id": str(uuid.uuid4()), "incident_id": incident_id, "author": user["sub"], "body": payload.body, "created_at": now()}
        db.execute("INSERT INTO notes VALUES (?,?,?,?,?)", tuple(note.values())); audit(db, user["sub"], "incident.note_added", incident_id)
        return note

    @app.get("/api/v1/intelligence/{indicator}")
    def intelligence(indicator: str, user: dict = Depends(actor)) -> dict: return enrich(indicator)

    @app.post("/api/v1/incidents/{incident_id}/assistant")
    def investigate(incident_id: str, payload: AssistantRequest, user: dict = Depends(actor)) -> dict:
        incident = incident_view(db, incident_id)
        if not incident: raise HTTPException(status_code=404, detail="Incident not found")
        try:
            response = investigate_with_provider(incident, payload.question, settings) or assistant_summary(incident, payload.question)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        audit(db, user["sub"], "assistant.used", incident_id, {"mode": response["mode"]})
        return response

    @app.get("/api/v1/rules")
    def rules(user: dict = Depends(actor)) -> dict: return RULES

    @app.get("/api/v1/overview")
    def overview(user: dict = Depends(actor)) -> dict:
        return {"events": db.one("SELECT COUNT(*) AS count FROM events")["count"], "alerts": db.one("SELECT COUNT(*) AS count FROM alerts")["count"], "incidents": db.one("SELECT COUNT(*) AS count FROM incidents")["count"], "severity": db.many("SELECT severity,COUNT(*) AS count FROM events GROUP BY severity"), "activity": db.many("SELECT * FROM audits ORDER BY created_at DESC LIMIT 15")}
    return app


app = create_app()

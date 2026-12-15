from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from .db import Database
from .detection import detect, severity_for
from .intelligence import enrich


def now() -> str:
    return datetime.now(UTC).isoformat()


def audit(db: Database, actor: str, action: str, target: str, metadata: dict | None = None) -> None:
    db.execute("INSERT INTO audits VALUES (?,?,?,?,?,?)", (str(uuid.uuid4()), actor, action, target, db.pack(metadata or {}), now()))


def ingest(db: Database, payload: dict, actor: str) -> tuple[dict, bool]:
    timestamp = payload["timestamp"].astimezone(UTC)
    severity = payload["severity"] or severity_for(payload["event_type"])
    normalized = {**payload, "timestamp": timestamp.isoformat(), "severity": severity}
    fingerprint = hashlib.sha256(db.pack({key: normalized[key] for key in ["event_type", "timestamp", "source", "actor", "asset", "ip", "indicator", "details"]}).encode()).hexdigest()
    existing = db.one("SELECT id FROM events WHERE fingerprint=?", (fingerprint,))
    if existing:
        return {"id": existing["id"], "deduplicated": True}, False
    event_id = str(uuid.uuid4())
    db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id, fingerprint, normalized["event_type"], normalized["timestamp"], normalized["source"], normalized["actor"], normalized["asset"], severity, normalized.get("location"), normalized.get("ip"), normalized.get("indicator"), db.pack(normalized["details"]), now()))
    event = {**normalized, "id": event_id, "timestamp": timestamp}
    recent_rows = db.many("SELECT * FROM events WHERE timestamp>=?", ((timestamp - timedelta(minutes=15)).isoformat(),))
    recent = [{**row, "timestamp": datetime.fromisoformat(row["timestamp"])} for row in recent_rows]
    for finding in detect(event, recent):
        _upsert_alert_and_incident(db, finding, actor)
    if normalized.get("indicator"):
        indicator = enrich(normalized["indicator"])
        db.execute("INSERT OR REPLACE INTO enrichments VALUES (?,?,?,?,?,?,?,?)", tuple(indicator[key] for key in ["id", "indicator", "kind", "reputation", "confidence", "source", "observed_at", "details"]))
    audit(db, actor, "event.ingested", event_id, {"event_type": event["event_type"]})
    return {"id": event_id, "severity": severity, "deduplicated": False}, True


def _upsert_alert_and_incident(db: Database, finding: dict, actor: str) -> None:
    bucket = datetime.now(UTC).strftime("%Y-%m-%dT%H")
    fingerprint = hashlib.sha256(f"{finding['rule_id']}:{':'.join(sorted(finding['event_ids']))}:{bucket}".encode()).hexdigest()
    existing = db.one("SELECT id FROM alerts WHERE fingerprint=?", (fingerprint,))
    if existing:
        return
    alert_id = str(uuid.uuid4())
    db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?)", (alert_id, fingerprint, finding["rule_id"], finding["rule_version"], finding["severity"], finding["confidence"], finding["explanation"], db.pack(finding["event_ids"]), "open", now()))
    weights = {"low": 10, "medium": 30, "high": 60, "critical": 85}
    score = min(100, weights[finding["severity"]] + int(finding["confidence"] * 15) + min(15, len(finding["event_ids"]) * 2))
    incident_id = str(uuid.uuid4())
    explanation = f"{finding['severity']} alert (+{weights[finding['severity']]}); confidence {finding['confidence']:.0%}; {len(finding['event_ids'])} correlated events."
    db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?)", (incident_id, f"{finding['rule_id']}: {finding['explanation'][:90]}", "new", finding["severity"], score, explanation, None, db.pack([alert_id]), db.pack(finding["event_ids"]), now(), now()))
    audit(db, actor, "incident.created", incident_id, {"rule": finding["rule_id"], "risk_score": score})


def incident_view(db: Database, incident_id: str) -> dict | None:
    incident = db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
    if not incident:
        return None
    incident["alert_ids"], incident["event_ids"] = db.unpack(incident["alert_ids"]), db.unpack(incident["event_ids"])
    placeholders = ",".join("?" for _ in incident["event_ids"]) or "''"
    incident["events"] = db.many(f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp", tuple(incident["event_ids"]))
    incident["notes"] = db.many("SELECT author,body,created_at FROM notes WHERE incident_id=? ORDER BY created_at", (incident_id,))
    return incident


def assistant_summary(incident: dict, question: str) -> dict:
    evidence = [f"{event['timestamp']}: {event['event_type']} on {event['asset']} by {event['actor']}" for event in incident["events"]]
    return {"mode": "deterministic-offline", "observed_evidence": evidence,
            "summary": f"Incident is {incident['status']} with {incident['severity']} severity and risk score {incident['risk_score']}. {incident['risk_explanation']}",
            "hypotheses": ["Correlated events warrant investigation; the available evidence does not confirm compromise."],
            "questions": ["Was this activity expected for the account and asset?", "Do endpoint or identity logs show additional related activity?"],
            "next_steps": ["Validate the actor and asset context.", "Preserve relevant logs before changing containment state."],
            "question": question}

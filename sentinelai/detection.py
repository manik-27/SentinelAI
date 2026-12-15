from __future__ import annotations

from datetime import timedelta

RULES = {"AUTH-001": {"version": "1.0", "name": "Repeated authentication failures", "threshold": 5, "severity": "high"},
         "AUTH-002": {"version": "1.0", "name": "Impossible travel indicator", "threshold": 1, "severity": "high"},
         "PRIV-001": {"version": "1.0", "name": "Privilege escalation", "threshold": 1, "severity": "critical"},
         "API-001": {"version": "1.0", "name": "API abuse burst", "threshold": 20, "severity": "high"}}


def detect(event: dict, recent: list[dict]) -> list[dict]:
    window_start = event["timestamp"] - timedelta(minutes=15)
    window = [item for item in recent if item["timestamp"] >= window_start and item["actor"] == event["actor"]]
    findings: list[dict] = []
    failures = [item for item in window if item["event_type"] == "auth_failure"]
    if len(failures) >= RULES["AUTH-001"]["threshold"]:
        findings.append(_finding("AUTH-001", failures, f"{len(failures)} failed authentication attempts for {event['actor']} within 15 minutes."))
    successes = [item for item in window if item["event_type"] == "auth_success"]
    locations = {item.get("location") for item in successes if item.get("location")}
    if len(locations) >= 2:
        findings.append(_finding("AUTH-002", successes, "Successful logins for the same actor reported different locations within 15 minutes."))
    if event["event_type"] == "privilege_escalation":
        findings.append(_finding("PRIV-001", [event], "Privilege escalation event requires analyst review."))
    api_events = [item for item in window if item["event_type"] == "api_abuse"]
    if len(api_events) >= RULES["API-001"]["threshold"]:
        findings.append(_finding("API-001", api_events, f"{len(api_events)} API abuse events for {event['actor']} within 15 minutes."))
    return findings


def _finding(rule_id: str, events: list[dict], explanation: str) -> dict:
    rule = RULES[rule_id]
    return {"rule_id": rule_id, "rule_version": rule["version"], "severity": rule["severity"],
            "confidence": min(0.98, 0.55 + len(events) * 0.06), "explanation": explanation,
            "event_ids": [event["id"] for event in events]}


def severity_for(event_type: str) -> str:
    return {"privilege_escalation": "critical", "malware_indicator": "critical", "network_anomaly": "high",
            "api_abuse": "high", "auth_failure": "medium", "access_denied": "medium"}.get(event_type, "low")

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

OFFLINE_FIXTURES = {"203.0.113.66": ("malicious", 85, "offline-fixture", "Documentation-range indicator for deterministic demos."),
                    "bad.example": ("suspicious", 65, "offline-fixture", "Deterministic simulated domain reputation."),
                    "d41d8cd98f00b204e9800998ecf8427e": ("unknown", 10, "offline-fixture", "Known benign test hash; no malicious assertion.")}


def enrich(indicator: str) -> dict:
    reputation, confidence, source, details = OFFLINE_FIXTURES.get(indicator.lower(), ("unknown", 0, "offline-fixture", "No offline intelligence match; no live lookup was performed."))
    kind = "ip" if indicator.count(".") == 3 else "hash" if len(indicator) >= 32 else "domain"
    return {"id": hashlib.sha256(indicator.encode()).hexdigest()[:16], "indicator": indicator, "kind": kind,
            "reputation": reputation, "confidence": confidence, "source": source,
            "observed_at": datetime.now(UTC).isoformat(), "details": details}

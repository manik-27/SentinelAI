# SentinelAI

SentinelAI is a local-first, AI-assisted Security Operations Center workbench. It ingests validated security events, performs explainable rule detection and time-window correlation, creates risk-scored incidents, preserves an audit trail, and gives analysts a grounded investigation assistant.

It is a controlled defensive demo platform, not a production SIEM or a claim of reliable real-world attack detection.

## Run locally

```bash
cd ~/Developer/ManikPortfolio/SentinelAI
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
SENTINEL_ALLOW_BOOTSTRAP=true SENTINEL_TOKEN_SECRET="replace-this-locally" uvicorn sentinelai.app:app --reload
```

Open `http://localhost:8000`, create the one-time admin via `POST /api/v1/auth/bootstrap`, then sign in. Bootstrap is disabled by default. API documentation is available at `/docs`.

## What works

- REST and batch event ingestion with timezone validation, normalization, severity classification, deduplication, and rate limiting
- Explainable versioned detections: repeated failed logins, location inconsistency, privilege escalation, and API-abuse bursts
- Alert suppression, 15-minute correlation, risk-score explanations, incident lifecycle, assignment, notes, evidence timelines, and audit records
- Offline deterministic IP/domain/hash intelligence fixtures; no claim of live provider lookup
- Offline investigation assistant that separates observed evidence from hypotheses and safe next steps
- Signed, expiring bearer sessions; PBKDF2 password hashing; analyst/admin RBAC
- Dark responsive analyst dashboard connected to the real API

## Architecture

```text
Event API → validation/normalization → SQLite event store → rule correlation
                                                    ↓
Offline intelligence ← indicator enrichment     alerts → incidents → analyst console
                                                                  ↓
                                                       audit log / deterministic assistant
```

SQLite is deliberately used for reproducible local deployment. `sentinelai/db.py` supplies ordered, idempotent migrations; replace it with a PostgreSQL adapter for multi-user production use. See [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md), and [docs/testing.md](docs/testing.md).

## Security configuration

Copy `.env.example` to a local `.env` only if desired; never commit it. `SENTINEL_TOKEN_SECRET` must be replaced outside development. External OpenAI/VirusTotal placeholders are optional and not live-tested by this project.

## Tests

```bash
pytest -q
ruff check sentinelai tests
```

## Limits

Rules and offline intelligence are deterministic synthetic examples. The assistant never confirms compromise or executes actions. This build has no live external intelligence test, SIEM connector, asynchronous worker, or production authentication provider.

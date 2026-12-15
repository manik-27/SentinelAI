# Architecture and data schema

`events` holds normalized immutable security observations. `alerts` stores deduplicated rule findings and evidence IDs. `incidents` store lifecycle state, risk explanation, and related evidence. `notes`, `audits`, and `enrichments` preserve analyst and intelligence history. Migrations execute idempotently during startup from `sentinelai/db.py`.

Detection is intentionally synchronous and explainable: each rule has an identifier/version, threshold, severity, confidence, evidence set, and human-readable explanation. Correlation is bounded to a 15-minute actor window. Risk combines severity weight, detection confidence, and correlated-event count; its stored explanation states those contributors.

The deterministic assistant is the default, so no data is sent externally. When explicitly configured with `OPENAI_API_KEY`, the OpenAI-compatible adapter sends only the incident evidence and question to the configured endpoint; this optional path was not live-tested because no credentials were accessed.

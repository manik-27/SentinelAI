from __future__ import annotations

import json
import urllib.error
import urllib.request

from .config import Settings


def investigate_with_provider(incident: dict, question: str, settings: Settings) -> dict | None:
    """Optional, evidence-constrained OpenAI-compatible call. Returns None when unconfigured."""
    if not settings.openai_api_key:
        return None
    evidence = "\n".join(f"- {event['timestamp']}: {event['event_type']} actor={event['actor']} asset={event['asset']}" for event in incident["events"])
    payload = {"model": settings.openai_model, "temperature": 0, "messages": [
        {"role": "system", "content": "You are a defensive SOC assistant. Use only supplied evidence. Separate observed evidence from hypotheses. Never claim compromise is confirmed and never recommend destructive actions. Return concise plain text."},
        {"role": "user", "content": f"Question: {question}\nRisk explanation: {incident['risk_explanation']}\nEvidence:\n{evidence}"}]}
    request = urllib.request.Request(f"{settings.openai_base_url}/chat/completions", data=json.dumps(payload).encode(), method="POST", headers={"Authorization": f"Bearer {settings.openai_api_key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            content = json.loads(response.read())["choices"][0]["message"]["content"].strip()
    except (urllib.error.URLError, KeyError, IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError("Configured AI provider did not return a valid investigation response") from exc
    return {"mode": "openai-compatible", "observed_evidence": evidence.splitlines(), "summary": content,
            "hypotheses": ["Provider response may contain hypotheses; validate them against retained evidence."],
            "questions": [], "next_steps": ["Review the response against the evidence timeline before acting."], "question": question}

"""Optional LLM reasoning adapter (Ollama / OpenAI-compatible) with deterministic offline fallback."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Optional

from .correlator import IncidentDossier


def enrich_with_llm(dossier: IncidentDossier, model: str = "llama3.1:8b", endpoint: Optional[str] = None) -> str:
    """Request an executive brief from a local Ollama or OpenAI-compatible endpoint.

    Never transmits raw secrets; sends only structured correlated incident metadata.
    Falls back deterministically when offline or when no endpoint/API key is configured.
    """
    target_url = endpoint or os.environ.get("AEGIS_LLM_ENDPOINT", "").strip()
    if not target_url:
        return (
            "[Deterministic Engine Brief] "
            + dossier.executive_summary
            + " Recommended priority action: "
            + (dossier.containment_actions[0] if dossier.containment_actions else "None.")
        )

    prompt = (
        "You are a senior SecOps & OT/ICS incident responder. Provide a concise 3-sentence executive "
        "triage summary and priority containment order for the following correlated incident JSON:\n"
        + json.dumps({
            "incident_id": dossier.incident_id,
            "severity": dossier.overall_severity,
            "mitre_techniques": dossier.mitre_techniques,
            "affected_ips": dossier.affected_ips,
            "event_count": dossier.event_count,
            "containment_actions": dossier.containment_actions,
        }, indent=2)
    )

    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.1,
    }).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("AEGIS_LLM_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(target_url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["choices"][0]["message"]["content"].strip()
    except Exception as exc:  # noqa: BLE001
        return f"[Fallback Brief — LLM unreachable: {exc}] {dossier.executive_summary}"

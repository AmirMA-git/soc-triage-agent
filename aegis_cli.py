#!/usr/bin/env python3
"""CLI entrypoint for aegis-secops-agent."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aegis.correlator import correlate_incident, parse_log_lines
from aegis.llm_adapter import enrich_with_llm


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="aegis-agent",
        description="Deterministic + LLM-assisted SecOps, NetOps & OT/ICS incident triage CLI.",
    )
    parser.add_argument("--log", required=True, type=Path, help="Input syslog / Cisco IOS / OT alert log file")
    parser.add_argument("--incident-id", default="INC-2027-001", help="Incident dossier identifier")
    parser.add_argument("--llm-endpoint", default=None, help="Optional OpenAI-compatible / Ollama chat completions URL")
    parser.add_argument("--model", default="llama3.1:8b", help="Model name when --llm-endpoint is configured")
    parser.add_argument("--json-out", type=Path, help="Write structured incident dossier JSON")
    parser.add_argument("--strict", action="store_true", help="Exit with code 2 on HIGH or CRITICAL incidents")
    args = parser.parse_args()

    if not args.log.exists():
        print(f"[ERROR] Log file not found: {args.log}", file=sys.stderr)
        return 1

    lines = args.log.read_text(encoding="utf-8", errors="replace").splitlines()
    events = parse_log_lines(lines)
    dossier = correlate_incident(events, incident_id=args.incident_id)
    brief = enrich_with_llm(dossier, model=args.model, endpoint=args.llm_endpoint)

    print("========================================================================")
    print(f" AEGIS SECOPS AGENT // DOSSIER {dossier.incident_id} // SEVERITY: {dossier.overall_severity}")
    print("========================================================================")
    print(f" Correlated Events : {dossier.event_count}")
    print(f" MITRE Techniques  : {', '.join(dossier.mitre_techniques) or 'None'}")
    print(f" Source IPs        : {', '.join(dossier.affected_ips) or 'None'}")
    print("------------------------------------------------------------------------")
    print(f" BRIEF: {brief}")
    print("------------------------------------------------------------------------")
    print(" CONTAINMENT PLAYBOOK:")
    for idx, step in enumerate(dossier.containment_actions, start=1):
        print(f"   {idx}. {step}")

    if args.json_out:
        out = dossier.to_dict()
        out["agent_brief"] = brief
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(f"------------------------------------------------------------------------")
        print(f" Dossier written to: {args.json_out}")

    if args.strict and dossier.overall_severity in ("HIGH", "CRITICAL"):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

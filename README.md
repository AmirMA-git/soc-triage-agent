# aegis-secops-agent

**Deterministic + LLM-assisted SecOps, NetOps, and OT/ICS incident triage CLI correlating Linux auth, Cisco IOS syslog, and industrial control alerts into structured MITRE ATT&CK / ICS containment dossiers.**

> **LEGAL NOTICE & FULL USER LIABILITY DISCLAIMER**
>
> Designed strictly for **authorized defensive SOC/NetOps triage and incident response**.
> **Users bear 100% sole legal and financial responsibility for any unauthorized use or damage. The author (Amir M. Alimadadi) accepts zero liability.** See [LEGAL_NOTICE.md](LEGAL_NOTICE.md).

---

<p align="center">
  <img src="docs/agent-graph.svg" alt="Aegis SecOps Agent Operational Graph" width="100%" />
</p>

## Why Deterministic First, LLM Second

Production security teams cannot tolerate hallucinated IP addresses, invented MITRE technique IDs, or silent failures in air-gapped environments. `aegis-secops-agent` enforces a strict two-stage architecture:

1. **Deterministic Correlation Core (`aegis/correlator.py`)**: Zero third-party Python dependencies. Parses Linux `sshd`, Cisco IOS `%SEC_LOGIN`/`%SYS-5-CONFIG_I`, and OT/ICS (`MODBUS_WRITE_UNAUTH`, `S7COMM_PLC_STOP`) telemetry, scores burst brute-force patterns, maps exact MITRE ATT&CK & ATT&CK for ICS IDs, and synthesizes prioritized containment playbooks.
2. **Optional Air-Gapped / Local LLM Adapter (`aegis/llm_adapter.py`)**: Connects to local Ollama, vLLM, or any OpenAI-compatible endpoint (`AEGIS_LLM_ENDPOINT`) to generate concise CISO executive briefs—transmitting only structured metadata and falling back deterministically if offline.

## Quick Start

```bash
# Run offline deterministic triage on mixed Linux + Cisco IOS + OT/ICS logs
python3 aegis_cli.py --log samples/mixed_soc_ot.log --json-out incident-dossier.json --strict

# Optional: enrich with local Ollama / OpenAI-compatible model
AEGIS_LLM_ENDPOINT="http://127.0.0.1:11434/v1/chat/completions" \
  python3 aegis_cli.py --log samples/mixed_soc_ot.log --model llama3.1:8b

# Run test suite
python3 -m unittest discover -s tests -v
```

## License

[MIT License](LICENSE) · Authored by [Amir M. Alimadadi](https://am-alimadadi.com).

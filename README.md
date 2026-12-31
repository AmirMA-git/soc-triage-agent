# soc-triage-agent

<p align="left">
  <a href="https://github.com/AmirMA-git/soc-triage-agent/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/soc-triage-agent/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Framework-MITRE_ATT%26CK_%2B_ICS-4E8CC9?style=flat-square" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/Dependencies-Stdlib_Only-2FA37C?style=flat-square" alt="Stdlib Only" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

**Deterministic + LLM-assisted SOC, NetOps, and OT/ICS incident triage CLI that correlates Linux authentication logs, Cisco IOS syslogs, and industrial control alerts into structured MITRE ATT&CK / ICS containment dossiers.**

---

## Overview & Design Philosophy

Relying purely on generative language models for security triage introduces unacceptable operational risk: models can hallucinate IP addresses, misclassify MITRE technique IDs, or fail outright inside segmented networks without internet access.

`soc-triage-agent` enforces a strict **two-stage architecture**:

1. **Deterministic Correlation Core (`aegis/correlator.py`)**: Uses only the Python standard library to parse multi-plane logs, detect burst authentication anomalies, calculate overall incident severity, map exact MITRE ATT&CK and MITRE ATT&CK for ICS identifiers, and synthesize concrete containment steps.
2. **Optional Air-Gapped / Local LLM Adapter (`aegis/llm_adapter.py`)**: Connects to local Ollama, vLLM, or any OpenAI-compatible chat completions endpoint to summarize the pre-verified incident JSON into a concise executive brief—falling back cleanly to a deterministic summary whenever offline.

<p align="center">
  <img src="docs/agent-graph.svg" alt="SOC Triage Agent Operational Architecture" width="100%" />
</p>

## CLI Incident Dossier Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="SOC Triage Agent CLI Output" width="100%" />
</p>

---

## Supported Telemetry Sources

| Telemetry Plane | Event Patterns Parsed | Mapped MITRE IDs |
| :--- | :--- | :--- |
| **Linux Authentication** | `sshd` failed password bursts, accepted direct `root` publickey logins | `T1110`, `T1078.003` |
| **Cisco IOS / Network Ops** | `%SEC_LOGIN-4-LOGIN_FAILED`, `%SYS-5-CONFIG_I` running-config changes | `T1110`, `T1562` |
| **OT / ICS Telemetry** | `MODBUS_WRITE_UNAUTH`, `S7COMM_PLC_STOP` (compatible with `ics-packet-guard`) | `ICS-T0855`, `ICS-T0816` |

---

## Usage Guide

### 1. Offline Deterministic Triage

```bash
git clone https://github.com/AmirMA-git/soc-triage-agent.git
cd soc-triage-agent

python3 aegis_cli.py \
  --log samples/mixed_soc_ot.log \
  --incident-id INC-2027-001 \
  --json-out reports/dossier.json \
  --strict
```

### 2. Optional Local LLM Brief Enrichment (Ollama / OpenAI-Compatible)

```bash
AEGIS_LLM_ENDPOINT="http://127.0.0.1:11434/v1/chat/completions" \
  python3 aegis_cli.py \
  --log samples/mixed_soc_ot.log \
  --model llama3.1:8b
```

Set `AEGIS_LLM_API_KEY` only if your endpoint requires bearer authentication. Raw credentials are never written to incident dossiers.

### CLI Options Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--log <path>` | *(required)* | Input syslog, Cisco IOS, or OT alert log file. |
| `--incident-id <id>` | `INC-2027-001` | Identifier assigned to the generated incident dossier. |
| `--llm-endpoint <url>` | `$AEGIS_LLM_ENDPOINT` | Optional OpenAI-compatible chat completions URL. |
| `--model <name>` | `llama3.1:8b` | Model identifier sent to the LLM endpoint when enabled. |
| `--json-out <path>` | *(none)* | Export full structured dossier and containment playbook as JSON. |
| `--strict` | `false` | Return exit code `2` if incident severity is `HIGH` or `CRITICAL`. |

---

## Testing & Repository Structure

```bash
python3 -m unittest discover -s tests -v
```

```text
soc-triage-agent/
├── aegis/
│   ├── __init__.py
│   ├── correlator.py           # Deterministic log parsers, MITRE mapping & playbooks
│   └── llm_adapter.py          # Optional Ollama / OpenAI-compatible executive brief adapter
├── aegis_cli.py                # CLI entrypoint
├── samples/mixed_soc_ot.log    # Multi-plane Linux + Cisco IOS + OT/ICS test fixture
├── tests/test_correlator.py    # Automated unit tests
└── .github/workflows/ci.yml    # GitHub Actions verification pipeline
```

---

## Responsible Use & Legal Notice

This tool is built exclusively for **authorized defensive security operations, incident response, and network diagnostics**. Users bear sole legal and operational responsibility for ensuring authorized deployment; the author accepts zero liability for misuse. See [LEGAL_NOTICE.md](LEGAL_NOTICE.md).

## License

Released under the [MIT License](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).

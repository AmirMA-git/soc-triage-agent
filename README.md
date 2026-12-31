# soc-triage-agent

<p align="left">
  <a href="https://github.com/AmirMA-git/soc-triage-agent/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/soc-triage-agent/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Framework-MITRE_ATT%26CK_%2B_ICS-4E8CC9?style=flat-square" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/Dependencies-Stdlib_Only-2FA37C?style=flat-square" alt="Stdlib Only" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

Two-stage SOC, NetOps, and OT/ICS incident triage CLI correlating Linux auth logs, Cisco IOS syslogs, and industrial control alerts into MITRE ATT&CK containment dossiers.

---

## Design

Handing raw logs directly to an LLM for security triage creates avoidable failure modes: models can invent IP addresses, guess MITRE IDs, or break altogether in segmented networks without outbound API access.

`soc-triage-agent` separates deterministic parsing from optional summarization. `aegis/correlator.py` runs purely on the Python standard library to extract events, detect brute-force bursts, assign severity, map MITRE ATT&CK and ATT&CK for ICS technique IDs, and build concrete containment actions. If `AEGIS_LLM_ENDPOINT` is configured, `aegis/llm_adapter.py` sends only the structured incident summary to a local Ollama, vLLM, or OpenAI-compatible endpoint for an executive brief, falling back to a deterministic summary whenever offline.

<p align="center">
  <img src="docs/agent-graph.svg" alt="SOC Triage Agent Operational Architecture" width="100%" />
</p>

## CLI Incident Dossier Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="SOC Triage Agent CLI Output" width="100%" />
</p>

---

## Telemetry Coverage

| Source | Parsed Patterns | MITRE IDs |
| :--- | :--- | :--- |
| Linux Auth | `sshd` failed password bursts, accepted `root` publickey logins | `T1110`, `T1078.003` |
| Cisco IOS | `%SEC_LOGIN-4-LOGIN_FAILED`, `%SYS-5-CONFIG_I` config modifications | `T1110`, `T1562` |
| OT / ICS Alerts | `MODBUS_WRITE_UNAUTH`, `S7COMM_PLC_STOP` (compatible with `ics-packet-guard`) | `ICS-T0855`, `ICS-T0816` |

---

## Usage

Run offline deterministic triage:

```bash
git clone https://github.com/AmirMA-git/soc-triage-agent.git
cd soc-triage-agent

python3 aegis_cli.py \
  --log samples/mixed_soc_ot.log \
  --incident-id INC-2027-001 \
  --json-out reports/dossier.json \
  --strict
```

Optional local LLM brief enrichment:

```bash
AEGIS_LLM_ENDPOINT="http://127.0.0.1:11434/v1/chat/completions" \
  python3 aegis_cli.py \
  --log samples/mixed_soc_ot.log \
  --model llama3.1:8b
```

Set `AEGIS_LLM_API_KEY` if your endpoint requires bearer auth. Credentials are never written to output files. Package installation (`pip install .` exposing `soc-triage`) and a slim `Dockerfile` are included.

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--log <path>` | *(required)* | Input syslog, Cisco IOS, or OT alert log file. |
| `--incident-id <id>` | `INC-2027-001` | Identifier assigned to the incident dossier. |
| `--llm-endpoint <url>` | `$AEGIS_LLM_ENDPOINT` | Optional OpenAI-compatible chat completions URL. |
| `--model <name>` | `llama3.1:8b` | Model name sent to the LLM endpoint. |
| `--json-out <path>` | *(none)* | Write structured dossier and containment steps as JSON. |
| `--strict` | `false` | Exit with code `2` on `HIGH` or `CRITICAL` severity. |

---

## Testing & Layout

```bash
python3 -m unittest discover -s tests -v
```

```text
soc-triage-agent/
├── aegis/
│   ├── __init__.py
│   ├── correlator.py           # Deterministic parsers, MITRE mapping & playbooks
│   └── llm_adapter.py          # Optional Ollama / OpenAI-compatible brief adapter
├── aegis_cli.py                # CLI entrypoint
├── pyproject.toml              # PEP 621 package metadata (soc-triage entrypoint)
├── Dockerfile                  # Python 3.12 slim image
├── samples/mixed_soc_ot.log    # Linux + Cisco IOS + OT/ICS fixture
├── tests/test_correlator.py    # Unit tests
└── .github/workflows/ci.yml    # GitHub Actions CI
```

---

## Responsible Use & License

Built for authorized defensive security operations, incident response, and network diagnostics. Users bear sole legal and operational responsibility for authorized use; the author accepts no liability for misuse. See [LEGAL_NOTICE.md](LEGAL_NOTICE.md) and [SECURITY.md](SECURITY.md).

MIT License. See [LICENSE](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).

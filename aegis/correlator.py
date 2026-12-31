"""Core log telemetry parsers & MITRE ATT&CK / ICS correlation engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Dict, List, Optional


@dataclass
class TelemetryEvent:
    line_no: int
    source: str
    category: str
    severity: str
    mitre_id: str
    src_ip: Optional[str]
    summary: str
    raw: str


@dataclass
class IncidentDossier:
    incident_id: str
    overall_severity: str
    confidence: float
    mitre_techniques: List[str]
    affected_ips: List[str]
    event_count: int
    executive_summary: str
    containment_actions: List[str]
    events: List[Dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


RULES = [
    (
        re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)", re.I),
        "linux_auth", "SSH_BRUTEFORCE_ATTEMPT", "MEDIUM", "T1110",
        "SSH authentication failure targeting account '{user}' from {ip}",
    ),
    (
        re.compile(r"Accepted publickey for root from (?P<ip>\d+\.\d+\.\d+\.\d+)", re.I),
        "linux_auth", "PRIVILEGED_ROOT_LOGIN", "HIGH", "T1078.003",
        "Direct root SSH login accepted from {ip}",
    ),
    (
        re.compile(r"%SEC_LOGIN-4-LOGIN_FAILED:.*Source:\s*(?P<ip>\d+\.\d+\.\d+\.\d+)", re.I),
        "cisco_ios", "CISCO_VTY_AUTH_FAIL", "MEDIUM", "T1110",
        "Cisco IOS VTY/console login failure from {ip}",
    ),
    (
        re.compile(r"%SYS-5-CONFIG_I: Configured from .* by (?P<user>\S+) on vty\d+ \((?P<ip>\d+\.\d+\.\d+\.\d+)\)", re.I),
        "cisco_ios", "NETWORK_CONFIG_CHANGE", "HIGH", "T1562",
        "Cisco IOS running configuration modified by '{user}' via {ip}",
    ),
    (
        re.compile(r"MODBUS_WRITE_UNAUTH.*src=(?P<ip>\d+\.\d+\.\d+\.\d+).*reg=(?P<reg>\d+)", re.I),
        "ot_ics", "UNAUTHORIZED_ICS_REGISTER_WRITE", "CRITICAL", "ICS-T0855",
        "Unauthorized Modbus write from {ip} targeting holding register {reg}",
    ),
    (
        re.compile(r"S7COMM_PLC_STOP.*src=(?P<ip>\d+\.\d+\.\d+\.\d+).*plc=(?P<plc>\S+)", re.I),
        "ot_ics", "ICS_PLC_STOP_COMMAND", "CRITICAL", "ICS-T0816",
        "Critical Siemens S7 PLC STOP command issued by {ip} against {plc}",
    ),
]

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def parse_log_lines(lines: List[str]) -> List[TelemetryEvent]:
    events: List[TelemetryEvent] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for pattern, src, cat, sev, mitre, tpl in RULES:
            m = pattern.search(stripped)
            if m:
                gd = m.groupdict()
                events.append(TelemetryEvent(
                    line_no=idx,
                    source=src,
                    category=cat,
                    severity=sev,
                    mitre_id=mitre,
                    src_ip=gd.get("ip"),
                    summary=tpl.format(**gd),
                    raw=stripped,
                ))
                break
    return events


def correlate_incident(events: List[TelemetryEvent], incident_id: str = "INC-2027-001") -> IncidentDossier:
    if not events:
        return IncidentDossier(
            incident_id=incident_id,
            overall_severity="LOW",
            confidence=0.95,
            mitre_techniques=[],
            affected_ips=[],
            event_count=0,
            executive_summary="No actionable security or network anomalies detected in supplied telemetry.",
            containment_actions=["Continue baseline monitoring."],
            events=[],
        )

    max_sev = max(events, key=lambda e: SEVERITY_RANK.get(e.severity, 0)).severity
    techniques = sorted({e.mitre_id for e in events})
    ips = sorted({e.src_ip for e in events if e.src_ip})

    # Elevate brute-force bursts (>=3 failures from same IP)
    ip_fail_counts: Dict[str, int] = {}
    for ev in events:
        if ev.category in ("SSH_BRUTEFORCE_ATTEMPT", "CISCO_VTY_AUTH_FAIL") and ev.src_ip:
            ip_fail_counts[ev.src_ip] = ip_fail_counts.get(ev.src_ip, 0) + 1
    if any(c >= 3 for c in ip_fail_counts.values()) and SEVERITY_RANK[max_sev] < SEVERITY_RANK["HIGH"]:
        max_sev = "HIGH"

    actions: List[str] = []
    if any(t.startswith("ICS-") for t in techniques):
        actions.append("Isolate Purdue Level 2/3 boundary ACLs immediately and block offending source IP(s) at the OT firewall.")
        actions.append("Verify PLC CPU operating mode and compare safety register setpoints against golden TIA Portal / Modicon backups.")
    if "T1110" in techniques:
        actions.append("Enforce rate-limiting / fail2ban or nftables drop rules for brute-force source IPs and verify key-only SSH/VTY auth.")
    if "T1562" in techniques or "T1078.003" in techniques:
        actions.append("Diff Cisco IOS startup-config vs running-config and audit authorized change-management tickets immediately.")

    summary = (
        f"Correlated {len(events)} high-signal event(s) across {len(ips)} source IP(s) "
        f"mapping to MITRE techniques {', '.join(techniques)}. "
        f"Assessed incident severity: {max_sev}."
    )

    return IncidentDossier(
        incident_id=incident_id,
        overall_severity=max_sev,
        confidence=0.92 if max_sev == "CRITICAL" else 0.86,
        mitre_techniques=techniques,
        affected_ips=ips,
        event_count=len(events),
        executive_summary=summary,
        containment_actions=actions,
        events=[asdict(e) for e in events],
    )

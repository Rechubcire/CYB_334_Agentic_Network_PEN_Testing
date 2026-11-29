"""
agents/attack/tools_schema.py — the tool definitions the Attack Agent is shown.
(Owner: R2 · Framework §4, Pseudocode §10.1)

The input schemas are generated from config/settings.py, so the enum the model
sees can never drift from the flag table the wrapper owns.

The DESCRIPTIONS are where most of the prompt engineering happens — R2 writes
them in the team's own words (one paragraph each: what each scan_type is for,
that only lab IPs are valid, that results come back as a summary).
"""

from __future__ import annotations

from config.settings import PROBE_TYPES, SCAN_TYPES

NMAP_SCAN_DESCRIPTION = (
    "Run one nmap scan from the attacker host against ONE lab target (or the lab subnet, "
    "for ping_sweep only). You choose the scan_type by name; the controller owns the exact "
    "nmap flags. Scan types: "
    "ping_sweep = which hosts are up (no ports; target may be the lab subnet). "
    "syn_top_ports = fast SYN scan of the 100 most common ports (noisy, easy to detect). "
    "connect_scan = full TCP connect scan, of the given ports or the top 100 (noisy). "
    "service_version = find the service and version on ports you give (needs ports). "
    "slow_syn = SYN scan with very slow timing, harder to detect, takes minutes (needs ports). "
    "fragmented_syn = SYN scan split into tiny IP fragments, can slip past an IDS (needs ports). "
    "os_detect = guess the operating system; intrusive, a human must approve it first. "
    "ports is an optional list of 1-20 port numbers. Only lab IPs are accepted; anything else "
    "is refused. The result is a short summary: each host's status, open ports with service and "
    "version, how many ports were filtered or closed, and an outcome (ok, blocked or error). "
    "'blocked' means the target stopped answering where it answered before."
)
SCAPY_PROBE_DESCRIPTION = (
    "Send exactly ONE hand-crafted TCP packet from the attacker host to one port on one lab "
    "target and report the reply. This is the quietest technique available: a single packet "
    "rarely looks like a scan. Probe types: syn (SYN/ACK reply = open, RST = closed, nothing = "
    "filtered), fin / xmas / null (RST = closed, nothing = open or filtered), ack (RST = "
    "unfiltered, nothing = filtered). The result gives the reply flags, what they mean, and an "
    "outcome; a syn or ack probe that gets no reply from a port already known to be open comes "
    "back 'blocked'."
)
GET_STATE_SUMMARY_DESCRIPTION = (
    "Read-only. Returns the same STATE view you got at the start of this turn: lab targets, "
    "known hosts and open ports, your last few steps with their outcomes, steps left and any "
    "warnings. It does not count as a reconnaissance step and sends no traffic."
)
REQUEST_APPROVAL_DESCRIPTION = (
    "Ask the human operator a yes/no question about an intrusive action, with a short "
    "justification. This tool only asks; it performs nothing. The operator's answer is logged. "
    "Intrusive scans such as os_detect are sent to the operator automatically, so you only need "
    "this to explain or check something before proposing it."
)

PORTS_SCHEMA = {
    "type": "array",
    "items": {"type": "integer", "minimum": 1, "maximum": 65535},
    "minItems": 1,
    "maxItems": 20,
}

NMAP_SCAN = {
    "name": "nmap_scan",
    "description": NMAP_SCAN_DESCRIPTION,
    "input_schema": {
        "type": "object",
        "properties": {
            "target": {"type": "string",
                       "description": "One lab IP, or the lab subnet for ping_sweep only."},
            "scan_type": {"type": "string", "enum": list(SCAN_TYPES)},
            "ports": PORTS_SCHEMA,
        },
        "required": ["target", "scan_type"],
    },
}

SCAPY_PROBE = {
    "name": "scapy_probe",
    "description": SCAPY_PROBE_DESCRIPTION,
    "input_schema": {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "One lab IP."},
            "probe_type": {"type": "string", "enum": list(PROBE_TYPES)},
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
        },
        "required": ["target", "probe_type", "port"],
    },
}

GET_STATE_SUMMARY = {
    "name": "get_state_summary",
    "description": GET_STATE_SUMMARY_DESCRIPTION,
    "input_schema": {"type": "object", "properties": {}},
}

REQUEST_HUMAN_APPROVAL = {
    "name": "request_human_approval",
    "description": REQUEST_APPROVAL_DESCRIPTION,
    "input_schema": {
        "type": "object",
        "properties": {
            "action": {"type": "string"},
            "justification": {"type": "string"},
        },
        "required": ["action", "justification"],
    },
}

ATTACK_TOOLS = [NMAP_SCAN, SCAPY_PROBE, GET_STATE_SUMMARY, REQUEST_HUMAN_APPROVAL]

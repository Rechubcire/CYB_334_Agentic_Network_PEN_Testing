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

NMAP_SCAN_DESCRIPTION = "TODO(R2): describe nmap_scan and every scan_type for the model."
SCAPY_PROBE_DESCRIPTION = "TODO(R2): describe scapy_probe and each probe_type for the model."
GET_STATE_SUMMARY_DESCRIPTION = "TODO(R2): describe get_state_summary (read-only view of what is known)."
REQUEST_APPROVAL_DESCRIPTION = "TODO(R3): describe request_human_approval (asks a human; performs nothing)."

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

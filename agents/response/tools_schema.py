"""
agents/response/tools_schema.py — tool definitions the Response Agent is shown.
(Owner: R3 · Framework §4)
"""

from __future__ import annotations

from agents.attack.tools_schema import GET_STATE_SUMMARY, REQUEST_HUMAN_APPROVAL

BLOCK_HOST = {
    "name": "block_host",
    # Plain-language description the model reads. The flow it names is in
    # agents/response/flows.py (block_host): an Open vSwitch drop rule on s1.
    "description": (
        "Block one lab machine. This installs an Open vSwitch drop rule on the lab "
        "switch (s1) that drops all IP traffic whose source is src_ip. Use it only on "
        "the attacking source of a finding, never on a target host. Blocking an address "
        "that is already blocked does nothing, so it is safe to repeat. Give a one-sentence "
        "reason that cites the finding (its ID, alert count, and the hosts it hit)."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "src_ip": {
                "type": "string",
                "description": "Lab source IP address to block. Must be the attacker, not a target.",
            },
            "reason": {"type": "string", "description": "One sentence citing the finding."},
        },
        "required": ["src_ip", "reason"],
    },
}

UNBLOCK_HOST = {
    "name": "unblock_host",
    "description": (
        "Remove a block that this run added on the lab switch (s1), so traffic from "
        "src_ip is allowed again. Use it only for an address this run blocked. It does "
        "not touch any other drop rule."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "src_ip": {
                "type": "string",
                "description": "Lab source IP address of a block this run added.",
            },
        },
        "required": ["src_ip"],
    },
}

RESPONSE_TOOLS = [BLOCK_HOST, UNBLOCK_HOST, GET_STATE_SUMMARY, REQUEST_HUMAN_APPROVAL]

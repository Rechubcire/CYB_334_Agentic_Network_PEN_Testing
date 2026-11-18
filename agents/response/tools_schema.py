"""
agents/response/tools_schema.py — tool definitions the Response Agent is shown.
(Owner: R3 · Framework §4)
"""

from __future__ import annotations

from agents.attack.tools_schema import GET_STATE_SUMMARY, REQUEST_HUMAN_APPROVAL

BLOCK_HOST = {
    "name": "block_host",
    "description": "TODO(R3): describe block_host — drop all IP traffic from one lab "
                   "source on the lab switch; never a target host.",
    "input_schema": {
        "type": "object",
        "properties": {
            "src_ip": {"type": "string", "description": "Lab source IP to block."},
            "reason": {"type": "string", "description": "One sentence citing the finding."},
        },
        "required": ["src_ip", "reason"],
    },
}

UNBLOCK_HOST = {
    "name": "unblock_host",
    "description": "TODO(R3): describe unblock_host — remove a block this run added.",
    "input_schema": {
        "type": "object",
        "properties": {"src_ip": {"type": "string"}},
        "required": ["src_ip"],
    },
}

RESPONSE_TOOLS = [BLOCK_HOST, UNBLOCK_HOST, GET_STATE_SUMMARY, REQUEST_HUMAN_APPROVAL]

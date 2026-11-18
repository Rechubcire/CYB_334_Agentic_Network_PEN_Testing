"""
agents/response/agent.py — one Response Agent turn.  (Owner: R3 · Pseudocode §12.3)

Reads new findings, rates each against the rubric, picks the least drastic
action that fits.  The second agentic decision — and the one the audience
notices, because it visibly stops the attacker.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from agents.common import load_prompt
from agents.response.tools_schema import RESPONSE_TOOLS
from controller.agent_loop import AgentSpec

PROMPT_FILE = Path(__file__).with_name("prompt.txt")

TASK_TEXT = (
    "New findings are below. Rate each with the rubric and act. Use block_host "
    "only for lab sources, never a target. End with a JSON list, one entry per "
    "finding: [{finding_id, severity, action, reason}]"
)

RETRY_TEXT = "That was not valid JSON. Reply with only the JSON list."


def response_spec() -> AgentSpec:
    return AgentSpec(name="response", system_prompt=load_prompt(PROMPT_FILE),
                     tools=RESPONSE_TOOLS, one_tool_per_reply=False)


# ------------------------------------------------------------------- TODO (R3)
def response_turn(cfg: Mapping[str, Any], new_findings: list[dict], state: dict, llm: Any = None) -> None:
    """(§12.3)
    turn = run_agent_turn(cfg, response_spec(), TASK_TEXT + findings json, state, llm)
    decisions = parse_decisions(turn.final_text, new_findings)
    None -> one retry continuing turn.messages with RETRY_TEXT; still None -> []
    for each finding: its decision, or {severity: rubric_severity, action: "monitor",
        reason: "no decision returned"}; record_response(...)
    """
    raise NotImplementedError("TODO(R3): response_turn — Pseudocode §12.3")


def parse_decisions(text: str | None, new_findings: list[dict]) -> list[dict] | None:
    """Strip ``` fences, json.loads -> None on failure.
    Keep entries whose finding_id is one of new_findings, severity in rubric.SEVERITIES,
    action in rubric.ACTIONS."""
    raise NotImplementedError("TODO(R3): parse_decisions — Pseudocode §12.3")


def record_response(finding: Mapping, decision: Mapping, turn, state: dict) -> dict:
    """Build R-xxx {finding_id, severity, action, reason, rubric_severity,
    approved_by: "auto", applied_at}. For block_host: applied_at = the successful
    block_host call's time in turn.calls, else the existing active_blocks entry's
    applied_at, else action = "block_host (not applied)" + log error.
    Log a "decision" event when severity != rubric_severity. Append to state["responses"]."""
    raise NotImplementedError("TODO(R3): record_response — Pseudocode §12.3")

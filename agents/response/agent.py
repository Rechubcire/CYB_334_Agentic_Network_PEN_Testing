"""
agents/response/agent.py — one Response Agent turn.  (Owner: R3 · Pseudocode §12.3)

Reads new findings, rates each against the rubric, picks the least drastic
action that fits.  The second agentic decision — and the one the audience
notices, because it visibly stops the attacker.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping

from agents.common import load_prompt
from agents.response import rubric
from agents.response.rubric import rubric_severity
from agents.response.tools_schema import RESPONSE_TOOLS
from controller.agent_loop import AgentSpec, _split_reply, run_agent_turn
from controller.llm import call_model
from controller.log import log_event
from controller.state import next_id

# Finding fields shown to the model (same idea as state._findings_view).
FINDING_FIELDS = ("id", "src", "dst", "snort_sids", "snort_gids", "msg", "alert_count",
                  "first_seen", "linked_attack_step")

_FENCE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")

PROMPT_FILE = Path(__file__).with_name("prompt.txt")

# Must agree with prompt.txt: the model is told to reply with ONLY the JSON list.
TASK_TEXT = (
    "New findings are below. Rate each with the rubric and act. Use block_host "
    "only for lab sources, never a target. When your tool calls are done, reply "
    "with ONLY the JSON list, one entry per finding: [{finding_id, severity, action, reason}]"
)

RETRY_TEXT = "That was not valid JSON. Reply with only the JSON list."


def response_spec() -> AgentSpec:
    return AgentSpec(name="response", system_prompt=load_prompt(PROMPT_FILE),
                     tools=RESPONSE_TOOLS, one_tool_per_reply=False)


def response_turn(cfg: Mapping[str, Any], new_findings: list[dict], state: dict, llm: Any = None) -> None:
    """(§12.3)
    turn = run_agent_turn(cfg, response_spec(), TASK_TEXT + findings json, state, llm)
    decisions = parse_decisions(turn.final_text, new_findings)
    None -> one retry continuing turn.messages with RETRY_TEXT; still None -> []
    for each finding: its decision, or {severity: rubric_severity, action: "monitor",
        reason: "no decision returned"}; record_response(...)
    """
    compact = [{k: f[k] for k in FINDING_FIELDS if k in f} for f in new_findings]
    task = TASK_TEXT + "\n\nNEW FINDINGS:\n" + json.dumps(compact, default=str)
    turn = run_agent_turn(cfg, response_spec(), task, state, llm)

    decisions = parse_decisions(turn.final_text, new_findings)
    if decisions is None:
        decisions = parse_decisions(_retry_for_json(cfg, turn, state, llm), new_findings)
    if decisions is None:
        decisions = []

    for finding in new_findings:
        # first decision whose finding_id matches (the model may repeat an id)
        decision = next((d for d in decisions if d["finding_id"] == finding["id"]), None)
        if decision is None:
            decision = {"severity": rubric_severity(finding, state, cfg=cfg),
                        "action": "monitor", "reason": "no decision returned"}
        record_response(finding, decision, turn, state, cfg)


def _retry_for_json(cfg: Mapping[str, Any], turn, state: dict, llm: Any) -> str | None:
    """The ONE retry: continue the same conversation with RETRY_TEXT.

    run_agent_turn always starts a new conversation, so it cannot be reused here;
    instead we send turn.messages + one more user message through the same model
    function it uses (the FakeLLM's, or controller.llm.call_model).  The model
    client itself keeps state["counters"] and the "llm_call" log up to date, so
    nothing is double counted.  Returns the reply's text, or None.

    No retry if the turn never finished (final_text is None): the last message is
    then a user message and a second user message in a row is invalid.
    """
    if turn.final_text is None or not turn.messages or turn.messages[-1].get("role") != "assistant":
        return None
    caller = llm.call_model if llm is not None else call_model
    turn.messages.append({"role": "user", "content": RETRY_TEXT})
    response = caller(cfg, "response", response_spec().system_prompt, RESPONSE_TOOLS,
                      turn.messages, state)
    content = list(getattr(response, "content", None) or [])
    turn.messages.append({"role": "assistant", "content": content})
    _, texts, requests = _split_reply(content)
    if requests:
        # We asked for text only; tool calls in a retry are NOT run.
        log_event("error", "response", where="response_turn",
                  message="retry reply asked for tools; ignored")
        return None
    text = "\n".join(texts).strip()
    log_event("decision", "response", final_text=text, note="retry")
    return text


def _last_json_list(text: str) -> list | None:
    """The LAST JSON array in text whose items are all objects (an empty array counts).

    The model may write a sentence before its list, or a sentence after it.  We scan
    the '[' positions from the end, because the list is normally the last thing written.
    raw_decode reads one complete JSON value starting at a given index and ignores
    whatever comes after it, so trailing chatter such as "Let me know!" is harmless.
    The all-objects rule keeps a bracket inside a reason, such as "sids [1, 2]", from
    being taken for the list: [1, 2] parses as a JSON list, but its items are not objects.
    """
    decoder = json.JSONDecoder()
    for start in range(len(text) - 1, -1, -1):
        if text[start] != "[":
            continue
        try:
            value, _end = decoder.raw_decode(text, start)
        except ValueError:
            continue
        if isinstance(value, list) and all(isinstance(item, dict) for item in value):
            return value
    return None


def parse_decisions(text: str | None, new_findings: list[dict]) -> list[dict] | None:
    """Parse the model's reply into decision dicts; None when there is no JSON list at all.

    1. Strip ``` fences and json.loads the whole reply (the case the prompt asks for).
    2. If that is not a list, use the last JSON array in the reply (_last_json_list), so
       prose before the list or chatter after it does not cost a retry.
    Keep entries whose finding_id is one of new_findings, severity in rubric.SEVERITIES,
    action in rubric.ACTIONS."""
    if not isinstance(text, str):
        return None
    try:
        parsed = json.loads(_FENCE.sub("", text.strip()))
    except ValueError:
        parsed = None
    if not isinstance(parsed, list):
        parsed = _last_json_list(text)
    if parsed is None:
        return None
    known_ids = {f["id"] for f in new_findings}
    kept = []
    for entry in parsed:
        if (isinstance(entry, dict)
                and isinstance(entry.get("finding_id"), str) and entry["finding_id"] in known_ids
                and entry.get("severity") in rubric.SEVERITIES
                and entry.get("action") in rubric.ACTIONS):
            kept.append({**entry, "reason": str(entry.get("reason") or "")})
    return kept


def record_response(finding: Mapping, decision: Mapping, turn, state: dict,
                    cfg: Mapping[str, Any] | None = None) -> dict:
    """Build R-xxx {finding_id, severity, action, reason, rubric_severity,
    approved_by: "auto", applied_at}. For block_host: applied_at = the successful
    block_host call's time in turn.calls, else the existing active_blocks entry's
    applied_at, else action = "block_host (not applied)" + log error.
    Log a "decision" event when severity != rubric_severity. Append to state["responses"]."""
    expected = rubric_severity(finding, state, cfg=cfg)
    r = {"id": next_id("R", state["responses"]), "finding_id": finding["id"],
         "severity": decision["severity"], "action": decision["action"],
         "reason": decision.get("reason", ""), "rubric_severity": expected,
         "approved_by": "auto", "applied_at": None}

    if r["action"] == "block_host":
        src = finding.get("src")
        applied = None
        # a successful block_host call for THIS finding's source in this turn
        for request, result in turn.calls:
            if (request.get("tool") == "block_host" and not result.is_error
                    and (request.get("args") or {}).get("src_ip") == src):
                # data carries the time of the call; an "already blocked" reply has none
                applied = result.data.get("applied_at") or state["active_blocks"].get(src, {}).get("applied_at")
                break
        if applied is None and src in state["active_blocks"]:
            applied = state["active_blocks"][src].get("applied_at")   # blocked earlier in the run
        if applied is None:
            r["action"] = "block_host (not applied)"
            log_event("error", "response", where="record_response", finding_id=finding["id"],
                      message=f"model chose block_host for {src} but no block is active")
        r["applied_at"] = applied

    if r["severity"] != expected:
        log_event("decision", "response", note="rubric disagreement", finding_id=finding["id"],
                  model_severity=r["severity"], rubric_severity=expected)
    state["responses"].append(r)
    return r

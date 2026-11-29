"""
controller/agent_loop.py — the tool-calling loop shared by all three agents.
(Owners: R2 + R4 · Pseudocode §7.2)

The model answers with text (done for this turn) or with tool_use blocks.  We
run each request through execute() and send back tool_result blocks with the
SAME ids — every tool_use must get exactly one tool_result, even refused or
skipped ones, or the next API call fails.

Read the model provider's tool-use documentation first.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from controller.execute import execute
from controller.llm import call_model
from controller.log import log_event
from controller.state import summary_for

CUT_OFF_TEXT = "Your reply was cut off. Be shorter."
RESULT_MAX_CHARS = 8000        # a tool result is cut here so one huge result can't blow the token budget


@dataclass
class AgentSpec:
    """Everything the loop needs to know about one agent."""
    name: str                          # "attack" | "monitoring" | "response"
    system_prompt: str
    tools: list[dict]                  # tool definitions sent to the model
    one_tool_per_reply: bool = False   # True for the Attack Agent
    # Cap on tool calls across the WHOLE turn (not just one reply).  None -> use
    # limits.max_tool_calls_per_turn.  The Attack Agent sets 1: one attack step
    # per turn, so monitoring/response get to act between steps.
    max_tool_calls: Optional[int] = None


@dataclass
class TurnResult:
    reason: Optional[str] = None       # text the model wrote before its first tool call
    final_text: Optional[str] = None   # text of the reply with no tool calls (None if the turn never finished)
    calls: list = field(default_factory=list)   # [(request, ToolResult), ...]
    count: int = 0                     # tool calls actually executed this turn
    messages: list = field(default_factory=list)  # kept so response_turn can continue the conversation


def _get(block: Any, name: str) -> Any:
    """Read a field from an SDK block object or a plain dict (tests use both)."""
    if isinstance(block, Mapping):
        return block.get(name)
    return getattr(block, name, None)


def _split_reply(content: list) -> tuple[list[str], list[str], list[dict]]:
    """-> (text before the first tool request, all text, tool requests)."""
    before_tools: list[str] = []
    all_text: list[str] = []
    requests: list[dict] = []
    for block in content:
        kind = _get(block, "type")
        if kind == "text":
            text = _get(block, "text") or ""
            all_text.append(text)
            if not requests:
                before_tools.append(text)
        elif kind == "tool_use":
            requests.append({"id": _get(block, "id"), "tool": _get(block, "name"),
                             "args": _get(block, "input") or {}})
    return before_tools, all_text, requests


def _tool_result_block(request_id: str, summary: Any, is_error: bool) -> dict:
    content = summary if isinstance(summary, str) else json.dumps(summary, default=str)
    if len(content) > RESULT_MAX_CHARS:
        content = content[: RESULT_MAX_CHARS - 20] + " ...[cut]"
    return {"type": "tool_result", "tool_use_id": request_id,
            "content": content, "is_error": bool(is_error)}


def run_agent_turn(cfg: Mapping[str, Any], spec: AgentSpec, task_text: str,
                   state: dict, llm: Any = None) -> TurnResult:
    """One agent turn.  (Pseudocode §7.2)

    messages = [user: task_text + "\\n\\nSTATE:\\n" + summary_for(spec.name, state)]
    REPEAT:
        llm_calls += 1; past limits.max_llm_calls_per_turn -> log error "turn did not
            finish", return turn with final_text None
        response = call_model(cfg, spec.name, spec.system_prompt, spec.tools, messages, state)
                   (or llm.call_model(...) when a FakeLLM is passed in for the dry run)
        append the response content to messages as the assistant message
        if turn.reason is None: turn.reason = text blocks before the first tool_use
        requests = tool_use blocks
        if none: turn.final_text = text; log_event("decision", ...); return turn
        if stop_reason == "max_tokens": append user "Your reply was cut off. Be shorter."; continue
        results = run_requests(cfg, spec, requests, state, turn)
        append ONE user message holding all tool_result blocks

    Two details beyond the pseudocode:
      * The attack agent's one-shot state["warnings"] are cleared right after
        they are put into the first message, so each warning is shown once.
      * If a reply was cut off (max_tokens) WHILE it contained tool requests,
        those requests may be incomplete, so none of them is run.  Each one
        still gets a tool_result (an error) so the next API call stays valid,
        and the "cut off" text rides in the same user message.
    """
    caller = llm.call_model if llm is not None else call_model
    max_llm_calls = cfg["limits"]["max_llm_calls_per_turn"]

    first_message = f"{task_text}\n\nSTATE:\n{summary_for(spec.name, state)}"
    if spec.name == "attack":
        state["warnings"].clear()

    messages: list[dict] = [{"role": "user", "content": first_message}]
    turn = TurnResult(messages=messages)
    llm_calls = 0

    while True:
        llm_calls += 1
        if llm_calls > max_llm_calls:
            log_event("error", spec.name, where="agent_loop",
                      message=f"turn did not finish after {max_llm_calls} model calls")
            return turn

        response = caller(cfg, spec.name, spec.system_prompt, spec.tools, messages, state)
        content = list(_get(response, "content") or [])
        messages.append({"role": "assistant", "content": content})

        before_tools, all_text, requests = _split_reply(content)

        if turn.reason is None and requests:
            turn.reason = " ".join(before_tools).strip() or None

        if not requests:
            turn.final_text = "\n".join(all_text).strip()
            log_event("decision", spec.name, final_text=turn.final_text, reason=turn.reason)
            return turn

        if _get(response, "stop_reason") == "max_tokens":
            skipped = [_tool_result_block(r["id"], {"error": "reply was cut off; this call was not run"}, True)
                       for r in requests]
            messages.append({"role": "user",
                             "content": skipped + [{"type": "text", "text": CUT_OFF_TEXT}]})
            continue

        results = run_requests(cfg, spec, requests, state, turn)
        messages.append({"role": "user", "content": results})


def run_requests(cfg: Mapping[str, Any], spec: AgentSpec, requests: list,
                 state: dict, turn: TurnResult) -> list[dict]:
    """Turn tool_use blocks into tool_result blocks.  (Pseudocode §7.2)

    for each request, in order:
        one_tool_per_reply and not the first -> error "one tool per turn — this call was not run"
        turn.count >= limits.max_tool_calls_per_turn -> error "tool budget for this turn used
            up — give your final answer now"
        else: turn.count += 1; result = execute(cfg, spec.name, request, state);
              turn.calls.append((request, result))
        append {"type": "tool_result", "tool_use_id": request id,
                "content": json of result.summary, "is_error": result.is_error}
    """
    max_calls = cfg["limits"]["max_tool_calls_per_turn"]
    agent_cap = spec.max_tool_calls            # None -> only the global budget applies
    results: list[dict] = []
    for index, request in enumerate(requests):
        # Calls that count against the per-agent cap.  get_state_summary is
        # read-only (it can never start a scan), so it is exempt: otherwise an
        # attack turn that peeks at the state first would burn its one step.
        capped_used = sum(1 for req, _ in turn.calls if req["tool"] != "get_state_summary")
        if spec.one_tool_per_reply and index > 0:
            block = _tool_result_block(request["id"],
                                       {"error": "one tool per turn — this call was not run"}, True)
        elif (agent_cap is not None and request["tool"] != "get_state_summary"
              and capped_used >= agent_cap):
            block = _tool_result_block(request["id"],
                                       {"error": "one step per turn — reply with a short line of text now"},
                                       True)
        elif turn.count >= max_calls:
            block = _tool_result_block(request["id"],
                                       {"error": "tool budget for this turn used up — give your final answer now"},
                                       True)
        else:
            turn.count += 1
            result = execute(cfg, spec.name, request, state)
            turn.calls.append((request, result))
            block = _tool_result_block(request["id"], result.summary, result.is_error)
        results.append(block)
    return results

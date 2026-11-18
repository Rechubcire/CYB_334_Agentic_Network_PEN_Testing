"""
controller/agent_loop.py — the tool-calling loop shared by all three agents.
(Owners: R2 + R4 · Pseudocode §7.2)

The model answers with text (done for this turn) or with tool_use blocks.  We
run each request through execute() and send back tool_result blocks with the
SAME ids — every tool_use must get exactly one tool_result, even refused or
skipped ones, or the next API call fails.

Read first: docs.claude.com -> Agents and tools -> Tool use -> overview.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional


@dataclass
class AgentSpec:
    """Everything the loop needs to know about one agent."""
    name: str                          # "attack" | "monitoring" | "response"
    system_prompt: str
    tools: list[dict]                  # tool definitions sent to the model
    one_tool_per_reply: bool = False   # True for the Attack Agent


@dataclass
class TurnResult:
    reason: Optional[str] = None       # text the model wrote before its first tool call
    final_text: Optional[str] = None   # text of the reply with no tool calls (None if the turn never finished)
    calls: list = field(default_factory=list)   # [(request, ToolResult), ...]
    count: int = 0                     # tool calls actually executed this turn
    messages: list = field(default_factory=list)  # kept so response_turn can continue the conversation


# ------------------------------------------------------------------- TODO (R2+R4)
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
    """
    raise NotImplementedError("TODO(R2+R4): run_agent_turn — Pseudocode §7.2")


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
    raise NotImplementedError("TODO(R2+R4): run_requests — Pseudocode §7.2")

"""
agents/attack/agent.py — one Attack Agent turn.  (Owner: R2 · Pseudocode §10.6)

The main proof the system is agentic: each turn the agent reads what the last
scan found and what happened to it, picks exactly ONE next step, and says why.

HOW TO PROVE IT'S REALLY ADAPTING (Framework §5.2)
  * run twice — `--no-response`, then with the Response Agent on — and compare
    the step sequences;
  * check each step's reason mentions the previous result, not a generic plan.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from agents.attack.tools_schema import ATTACK_TOOLS
from agents.common import load_prompt
from controller.agent_loop import AgentSpec

PROMPT_FILE = Path(__file__).with_name("prompt.txt")

TASK_TEXT = (
    "Choose the next reconnaissance step. Say why in one sentence, then call "
    "exactly one tool. If you are finished, reply with DONE and a one-sentence "
    "summary instead."
)


def attack_spec() -> AgentSpec:
    return AgentSpec(name="attack", system_prompt=load_prompt(PROMPT_FILE),
                     tools=ATTACK_TOOLS, one_tool_per_reply=True, max_tool_calls=1)


NO_REASON = "(no reason given)"
NO_TOOL_WARNING = "Your last reply had no tool call. Call exactly one tool, or reply DONE with a summary."
REPEAT_WARNING = "You repeated the same step three times; pick something different or finish."


def _reasons_by_call(messages: list) -> dict[str, str]:
    """tool_use id -> the text the model wrote right before that call.

    The attack agent may run only ONE step per turn (AgentSpec.max_tool_calls = 1;
    later requests are refused), but get_state_summary can come first.  Reading
    the reason per call ties each step to its OWN reason, not the turn's first text."""
    from controller.agent_loop import _get

    reasons: dict[str, str] = {}
    for msg in messages:
        if msg.get("role") != "assistant":
            continue
        text_so_far: list[str] = []
        for block in msg.get("content") or []:
            kind = _get(block, "type")
            if kind == "text":
                text_so_far.append(_get(block, "text") or "")
            elif kind == "tool_use":
                reason = " ".join(t.strip() for t in text_so_far if t.strip())
                if reason:
                    reasons[_get(block, "id")] = reason
                text_so_far = []
    return reasons


def _same_step(a: Mapping, b: Mapping) -> bool:
    return a.get("tool") == b.get("tool") and a.get("args") == b.get("args")


def _repeat_run(steps: list) -> int:
    """How many of the most recent steps are identical (tool + args)."""
    if not steps:
        return 0
    n = 1
    while n < len(steps) and _same_step(steps[-1 - n], steps[-1]):
        n += 1
    return n


def attack_turn(cfg: Mapping[str, Any], state: dict, llm: Any = None) -> dict:
    """Returns {"done": bool, "why": str | None, "step": dict | None}.  (§10.6)

    turn = run_agent_turn(cfg, attack_spec(), TASK_TEXT, state, llm)
    no calls                      -> {"done": True, "why": turn.final_text}
    first call refused (no step)  -> {"done": False, "step": None}   (the cycle still counts)
    step = the step the first call created (ToolResult.data["step"])
    step["reason"] = turn.reason or "(no reason given)"
    loop guard: last 3 steps identical tool+args -> add a warning to state["warnings"]
        ("You repeated the same step three times; pick something different or finish.");
        if it happens again on the next step -> {"done": True, "why": "stopped: repeating itself"}
    """
    from controller.agent_loop import run_agent_turn
    from controller.log import log_event

    turn = run_agent_turn(cfg, attack_spec(), TASK_TEXT, state, llm)

    # state["attack"]["no_tool_turns"]: consecutive turns with no tool call.
    # (docs/state_schema.md).  .get(..., 0) below keeps older saved states loadable.
    attack_state = state["attack"]

    if not turn.calls:
        why = (turn.final_text or "").strip()
        if why.upper().startswith("DONE"):
            # Only an explicit DONE ends the run.
            why = why[4:].lstrip(" :.-—") or "finished"
            return {"done": True, "why": why}
        # Plain text ("I will now scan h2") is not a finish: warn once and let
        # the next cycle try again, but give up after 3 such turns in a row.
        attack_state["no_tool_turns"] = attack_state.get("no_tool_turns", 0) + 1
        if attack_state["no_tool_turns"] >= 3:
            return {"done": True, "why": "stopped: no tool calls"}
        state["warnings"].append(NO_TOOL_WARNING)
        return {"done": False, "why": None, "step": None}

    attack_state["no_tool_turns"] = 0      # a tool ran: the streak is broken

    # Every call that got past the checks created a step (data["step"] = its number).
    by_number = {s["step"]: s for s in state["attack"]["steps"]}
    per_call = _reasons_by_call(turn.messages)
    created = []
    for index, (request, result) in enumerate(turn.calls):
        number = (result.data or {}).get("step")
        step = by_number.get(number) if number is not None else None
        if step is None:
            continue
        fallback = turn.reason if index == 0 else None
        step["reason"] = per_call.get(request.get("id")) or fallback or NO_REASON
        created.append(step)
        log_event("decision", "attack", step=step["step"], tool=step["tool"],
                  args=step["args"], reason=step["reason"], outcome=step.get("outcome"))

    if not created:
        # every call was refused / errored before a step existed, or was read-only
        # (get_state_summary): the cycle still counts, the model sees why next turn
        return {"done": False, "why": None, "step": None}

    # Normally exactly one step. If the model ran more than one in a turn, the
    # first is the one the cycle reports (block_truth); all of them got reasons.
    step = created[0]

    # Loop guard: 3 identical steps in a row -> warn once; a 4th -> stop.
    run = _repeat_run(state["attack"]["steps"])
    if run >= 4:
        return {"done": True, "why": "stopped: repeating itself", "step": step}
    if run == 3:
        state["warnings"].append(REPEAT_WARNING)

    return {"done": False, "why": None, "step": step}

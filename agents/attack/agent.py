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
                     tools=ATTACK_TOOLS, one_tool_per_reply=True)


# ------------------------------------------------------------------- TODO (R2)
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
    raise NotImplementedError("TODO(R2): attack_turn — Pseudocode §10.6")

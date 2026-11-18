"""
controller/approval.py — the human approval gate.  (Owners: R3 + R4 · Pseudocode §5)

Track A: anything beyond reconnaissance needs explicit, logged human approval.
We have no exploitation tool, so the gate is made concrete by:
  * the intrusive scan type(s) in cfg["approval"]["intrusive_scan_types"] (os_detect)
  * the request_human_approval tool any agent can call

RULES
  * Nothing is approved by default. Timeout or any answer except exactly "yes" = no.
  * One approval covers one action, one time. It never carries over.
  * Every ask is logged: action, justification, answer, operator name, seconds waited.
  * Show it firing once in the demo.
"""

from __future__ import annotations

import select
import sys
import time
from typing import Any, Mapping, Optional

from controller.clock import now_iso
from controller.log import log_event

MAX_NAME_ATTEMPTS = 5      # empty names are re-asked this many times, then it counts as "no"
MAX_NAME_CHARS = 60


def needs_approval(cfg: Mapping[str, Any], tool: str, args: Mapping[str, Any]) -> bool:
    """True for an intrusive nmap scan_type or the request_human_approval tool;
    False for recon scans and in-lab blocks (those run automatically)."""
    if tool == "request_human_approval":
        return True
    if tool == "nmap_scan" and args.get("scan_type") in cfg["approval"]["intrusive_scan_types"]:
        return True
    return False


def _read_line(prompt: str, timeout_s: float) -> Optional[str]:
    """Print `prompt`, wait up to timeout_s for one line on the terminal.
    Returns the line without its newline, or None on timeout / end of input /
    a stdin that cannot be waited on (select needs a real file descriptor, which
    is Linux behavior — fine for the lab VM)."""
    print(prompt, end="", flush=True)
    try:
        ready, _, _ = select.select([sys.stdin], [], [], timeout_s)
    except (OSError, ValueError, TypeError):
        print()
        return None
    if not ready:
        print()                      # move off the prompt line
        return None
    line = sys.stdin.readline()
    if line == "":                   # EOF: nobody is there to answer
        return None
    return line.rstrip("\r\n")


def _record(state: dict, agent: str, action: str, approved: bool, by: Optional[str]) -> None:
    state.setdefault("approvals", []).append(
        {"agent": agent, "action": action, "approved": approved, "by": by, "time": now_iso()})


def ask_operator(cfg: Mapping[str, Any], action: str, justification: str,
                 state: dict, agent: str = "controller") -> dict:
    """Ask at the terminal. Returns {"approved": bool, "by": "human:<name>" | "auto-deny" | None}.

    - state["flags"]["approval_mode"] == "deny"  -> log + return not approved, by "auto-deny"
    - print a banner (action, justification, which agent asked)
    - read "Approve? (yes/no)" with cfg["approval"]["timeout_s"]
      (hint: select.select([sys.stdin], [], [], timeout) works on Linux)
    - only the exact answer "yes" approves; then read "Your name:" until not empty
    - log_event("approval", agent, action=..., justification=..., answer=...,
                operator=..., waited_s=...)

    Every ask (including auto-denied ones) is also appended to state["approvals"],
    so the run report lists them all.  "yes" is matched ignoring case and
    surrounding spaces; "y", "ok", "sure" and the like are a no.
    """
    started = time.monotonic()
    timeout_s = cfg["approval"]["timeout_s"]
    approved = False
    by: Optional[str] = None
    answer = ""
    operator: Optional[str] = None

    if state.get("flags", {}).get("approval_mode") == "deny":
        answer, operator, by = "no", "auto-deny", "auto-deny"
    else:
        print("\n" + "=" * 64)
        print(" HUMAN APPROVAL REQUIRED")
        print(f"   asked by      : {agent}")
        print(f"   action        : {action}")
        print(f"   justification : {justification}")
        print("=" * 64)
        reply = _read_line("Approve? (yes/no): ", timeout_s)
        if reply is None:
            answer = "(timed out / no input)"
        else:
            answer = reply.strip()
            if answer.lower() == "yes":
                for _ in range(MAX_NAME_ATTEMPTS):
                    name = _read_line("Your name: ", timeout_s)
                    if name is None:
                        break                       # no name = no approval
                    name = " ".join(name.split())[:MAX_NAME_CHARS]
                    if name:
                        approved, operator, by = True, name, f"human:{name}"
                        break

    waited = round(time.monotonic() - started, 3)
    log_event("approval", agent, action=action, justification=justification,
              answer=answer, approved=approved, operator=operator, waited_s=waited)
    _record(state, agent, action, approved, by)
    return {"approved": approved, "by": by}


def handle_request_human_approval(cfg: Mapping[str, Any], agent: str,
                                  args: Mapping[str, Any], state: dict) -> dict:
    """Handler for the request_human_approval tool: it only asks, it performs nothing.
    Append {agent, action, approved, by, time} to state["approvals"], return the result;
    the agent decides what to do with a yes or a no.

    (The append happens inside ask_operator, so an os_detect approval triggered
    by execute() is recorded the same way as one the agent asked for.)"""
    return ask_operator(cfg, args["action"], args["justification"], state, agent)

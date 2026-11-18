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

from typing import Any, Mapping


def needs_approval(cfg: Mapping[str, Any], tool: str, args: Mapping[str, Any]) -> bool:
    """True for an intrusive nmap scan_type or the request_human_approval tool;
    False for recon scans and in-lab blocks (those run automatically)."""
    raise NotImplementedError("TODO(R3+R4): needs_approval — Pseudocode §5")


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
    """
    raise NotImplementedError("TODO(R3+R4): ask_operator — Pseudocode §5")


def handle_request_human_approval(cfg: Mapping[str, Any], agent: str,
                                  args: Mapping[str, Any], state: dict) -> dict:
    """Handler for the request_human_approval tool: it only asks, it performs nothing.
    Append {agent, action, approved, by, time} to state["approvals"], return the result;
    the agent decides what to do with a yes or a no."""
    raise NotImplementedError("TODO(R3+R4): handle_request_human_approval — Pseudocode §5")

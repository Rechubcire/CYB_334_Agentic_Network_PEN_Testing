"""
agents/attack/scapy_wrapper.py — one crafted TCP packet from h1, plus the
step bookkeeping shared by every attack tool.  (Owner: R2 · Pseudocode §10.5)

Scapy must send from INSIDE h1's namespace, so we run a tiny helper script
(agents/attack/scapy_probe_helper.py) with run_in_host() instead of importing
Scapy into the controller process.  The helper prints one JSON line:
    {"reply": "SA" | "R" | "RA" | null}
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Optional

from config.settings import PROBE_TYPES  # name -> TCP flag string
from controller.clock import now_iso
from controller.scope import valid_attack_target

HELPER = Path(__file__).with_name("scapy_probe_helper.py")
REPLY_WAIT_S = 2                # Pseudocode §10.5: wait at most 2 s for the reply


# ------------------------------------------------------------------ checks
def check_probe_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """"ok" or a refusal reason: valid_attack_target(target), probe_type in PROBE_TYPES,
    one port 1-65535. Cap: exactly one packet per call (the helper only ever sends one)."""
    target = args.get("target")
    if not valid_attack_target(target, state):
        if target == state["scope"].get("attacker"):
            return f"{target} is the attacker itself; pick a target from {state['scope']['targets']}"
        return f"{target!r} is not a lab target; pick one IP from {state['scope']['targets']}"
    if args.get("probe_type") not in PROBE_TYPES:
        return f"unknown probe_type {args.get('probe_type')!r}; use one of {list(PROBE_TYPES)}"
    port = args.get("port")
    if type(port) is not int or not 1 <= port <= 65535:   # type(): True is not a port
        return "port must be one number between 1 and 65535"
    return "ok"


# ------------------------------------------------------------------ handler
def _run_helper(argv: list[str], timeout_s: float) -> tuple[int, str]:
    """Run the helper inside h1. Split out so tests can swap it for a fake."""
    from lab.topology import get_net, run_in_host
    return run_in_host(get_net(), "h1", argv, timeout_s)


def _parse_reply(output: str) -> tuple[bool, Optional[str]]:
    """(parsed ok, reply flags or None) from the helper's last JSON line."""
    for line in reversed((output or "").strip().splitlines()):
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict) and "reply" in data:
            reply = data["reply"]
            return True, (str(reply) if reply else None)
    return False, None


def scapy_probe(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Handler for scapy_probe. start_step -> send one packet IN h1, wait <= 2 s ->
    interpret -> finish_step(step, {"reply": flags or "no reply", "meaning": ...})."""
    probe_type, target, port = args["probe_type"], args["target"], args["port"]
    step = start_step(state, "scapy_probe", args)
    # sys.executable: the controller's own Python (the venv sees apt's scapy).
    argv = [sys.executable, str(HELPER), target, str(port), PROBE_TYPES[probe_type],
            str(REPLY_WAIT_S)]
    try:
        code, output = _run_helper(argv, cfg["timeouts"]["scapy_s"])
    except subprocess.TimeoutExpired:
        return finish_step(step, {"error": "probe timed out"})
    parsed, reply = _parse_reply(output)
    if code != 0 or not parsed:
        tail = (output or "").strip().splitlines()[-2:]
        return finish_step(step, {"error": f"probe failed (exit {code}): {' | '.join(tail)}"})

    meaning = interpret(probe_type, reply)
    summary = {"probe_type": probe_type, "target": target, "port": port,
               "reply": reply or "no reply", "meaning": meaning}
    outcome = probe_outcome(probe_type, reply, target, port, state)
    summary["outcome"] = outcome
    return finish_step(step, summary, outcome)


def interpret(probe_type: str, reply_flags: str | None) -> str:
    """syn: SYN/ACK open, RST closed, none filtered
    fin/xmas/null: RST closed, none open|filtered
    ack: RST unfiltered, none filtered"""
    flags = (reply_flags or "").upper()
    has_rst = "R" in flags
    if probe_type == "syn":
        if "S" in flags and "A" in flags:
            return "open"
        return "closed" if has_rst else "filtered"
    if probe_type in ("fin", "xmas", "null"):
        return "closed" if has_rst else "open|filtered"
    if probe_type == "ack":
        return "unfiltered" if has_rst else "filtered"
    return "unknown"


def probe_outcome(probe_type: str, reply_flags: str | None, target: str, port: int,
                  state: Mapping) -> str:
    """"blocked" when a SYN or ACK probe gets NO reply from a port we already saw open.
    In this lab nothing filters traffic except a drop flow, so silence there means
    we were cut off.  (fin/xmas/null are silent on open ports anyway, so they never
    count as blocked.)  Like infer_outcome: decided from what the probe saw only."""
    if reply_flags or probe_type not in ("syn", "ack"):
        return "ok"
    for host in state["attack"]["known_hosts"]:
        if host["ip"] == target and any(p["port"] == port for p in host["open_ports"]):
            return "blocked"
    return "ok"


# ------------------------------------------------------- step bookkeeping
def start_step(state: dict, tool: str, args: Mapping[str, Any]) -> dict:
    """counters.steps += 1; step = {step: n, tool, args, reason: None, started_at: now_iso()};
    append to state["attack"]["steps"]; return step.
    (Only called once the request passed every check — refused calls create no step.)"""
    state["counters"]["steps"] += 1
    step = {"step": state["counters"]["steps"], "tool": tool, "args": dict(args),
            "reason": None, "started_at": now_iso()}
    state["attack"]["steps"].append(step)
    return step


def finish_step(step: dict, summary: Any, outcome: str = "ok", raw_file: str | None = None):
    """step.result_summary = summary; step.outcome = outcome (or "error" for an error
    summary); step.ended_at = now_iso(); return ToolResult(summary, raw_file=raw_file,
    data={"step": step["step"]})."""
    from controller.execute import ToolResult

    is_error = isinstance(summary, Mapping) and "error" in summary
    step["result_summary"] = summary
    step["outcome"] = "error" if is_error else outcome
    step["ended_at"] = now_iso()
    return ToolResult(summary=summary, is_error=is_error, raw_file=raw_file,
                      data={"step": step["step"]})

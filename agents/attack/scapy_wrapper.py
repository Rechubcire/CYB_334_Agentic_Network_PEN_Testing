"""
agents/attack/scapy_wrapper.py — one crafted TCP packet from h1, plus the
step bookkeeping shared by every attack tool.  (Owner: R2 · Pseudocode §10.5)

Scapy must send from INSIDE h1's namespace. Simplest: run a tiny helper
script with h1's python (`run_in_host(net, "h1", ["python3", helper, ...])`)
rather than importing scapy in the controller process.
"""

from __future__ import annotations

from typing import Any, Mapping

from config.settings import PROBE_TYPES  # noqa: F401  name -> TCP flag string


# ------------------------------------------------------------------- TODO (R2)
def check_probe_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """"ok" or a refusal reason: valid_attack_target(target), probe_type in PROBE_TYPES,
    one port 1-65535. Cap: exactly one packet per call."""
    raise NotImplementedError("TODO(R2): check_probe_args — Pseudocode §6/§10.5")


def scapy_probe(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Handler for scapy_probe. start_step -> send one packet IN h1, wait <= 2 s ->
    interpret -> finish_step(step, {"reply": flags or "no reply", "meaning": ...})."""
    raise NotImplementedError("TODO(R2): scapy_probe — Pseudocode §10.5")


def interpret(probe_type: str, reply_flags: str | None) -> str:
    """syn: SYN/ACK open, RST closed, none filtered
    fin/xmas/null: RST closed, none open|filtered
    ack: RST unfiltered, none filtered"""
    raise NotImplementedError("TODO(R2): interpret — Pseudocode §10.5")


def start_step(state: dict, tool: str, args: Mapping[str, Any]) -> dict:
    """counters.steps += 1; step = {step: n, tool, args, reason: None, started_at: now_iso()};
    append to state["attack"]["steps"]; return step.
    (Only called once the request passed every check — refused calls create no step.)"""
    raise NotImplementedError("TODO(R2): start_step — Pseudocode §10.5")


def finish_step(step: dict, summary: Any, outcome: str = "ok", raw_file: str | None = None):
    """step.result_summary = summary; step.outcome = outcome (or "error" for an error
    summary); step.ended_at = now_iso(); return ToolResult(summary, raw_file=raw_file,
    data={"step": step["step"]})."""
    raise NotImplementedError("TODO(R2): finish_step — Pseudocode §10.5")

"""
agents/response/flows.py — block / unblock: real Open vSwitch drop flows on s1.
(Owner: R3 · Pseudocode §12.2)

The block lives only inside the Mininet topology, is easy to show with
`ovs-ofctl dump-flows s1`, and is easy to undo between demo runs.

    add:    ovs-ofctl add-flow s1 "priority=100,ip,nw_src=<ip>,actions=drop"
    remove: ovs-ofctl --strict del-flows s1 "priority=100,ip,nw_src=<ip>"

Always an argument list (["ovs-ofctl", "add-flow", switch, match]) — the IP is
already validated by the scope check before it gets here.
"""

from __future__ import annotations

import re
import subprocess
from typing import Any, Mapping

from controller.clock import now_iso
from controller.execute import ToolResult
from controller.log import log_event
from controller.scope import valid_block_source

BLOCK_PRIORITY = 100

# dump-flows prints one flow per line, e.g.
#   cookie=0x0, duration=3.2s, table=0, n_packets=0, n_bytes=0, priority=100,ip,nw_src=10.0.0.1 actions=drop
# The fields are separated by commas and spaces, so we split on both and compare
# WHOLE tokens (never substrings: "nw_src=10.0.0.1" must not match "nw_src=10.0.0.10").
_TOKEN_SPLIT = re.compile(r"[,\s]+")


def drop_match(src_ip: str) -> str:
    return f"priority={BLOCK_PRIORITY},ip,nw_src={src_ip}"


# ---------------------------------------------------------------- scope checks
def check_block_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """"ok" or a refusal reason: controller.scope.valid_block_source(src_ip), reason not empty."""
    if not valid_block_source(args.get("src_ip"), state):
        return "src_ip must be a lab address that is not a target host"
    reason = args.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return "reason must be a non-empty string"
    return "ok"


def check_unblock_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """"ok" or a refusal reason: valid_block_source(src_ip) AND src_ip in state["active_blocks"]."""
    src_ip = args.get("src_ip")
    if not valid_block_source(src_ip, state):
        return "src_ip must be a lab address that is not a target host"
    if src_ip not in state.get("active_blocks", {}):
        return f"{src_ip} is not currently blocked"
    return "ok"


# --------------------------------------------------------------- ovs helpers
def _ovs(cfg: Mapping[str, Any], argv: list[str]) -> tuple[int, str]:
    """Run one ovs-ofctl command (argument list, never a shell string) and
    return (return code, stdout + stderr).  A missing binary or a timeout is
    reported as a nonzero code instead of an exception, so callers only have
    to look at the code."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True,
                              timeout=cfg["timeouts"]["flow_s"])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"{type(exc).__name__}: {exc}"
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def _drop_flow_sources(dump_text: str) -> list[str]:
    """The nw_src of every priority=100 flow in `dump-flows` output (any action).
    Used by cleanup to find flows we did not record."""
    found: list[str] = []
    for line in dump_text.splitlines():
        tokens = _TOKEN_SPLIT.split(line.strip())
        if f"priority={BLOCK_PRIORITY}" not in tokens:
            continue
        for token in tokens:
            if token.startswith("nw_src="):
                found.append(token[len("nw_src="):])
    return found


def _has_drop_flow(dump_text: str, src_ip: str) -> bool:
    """True if one line of dump-flows is priority=100 + nw_src == src_ip (whole
    token) + actions=drop."""
    for line in dump_text.splitlines():
        tokens = _TOKEN_SPLIT.split(line.strip())
        if (f"priority={BLOCK_PRIORITY}" in tokens and f"nw_src={src_ip}" in tokens
                and "actions=drop" in tokens):
            return True
    return False


# ------------------------------------------------------------------- handlers
def block_host(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Already in active_blocks -> ToolResult({"ok": True, "summary": "already blocked"})  (idempotent)
    add-flow drop_match(src_ip) + ",actions=drop"; dump-flows and confirm it is there,
    else ToolResult.error("flow not installed").
    state["active_blocks"][src_ip] = {"applied_at": now_iso(), "reason": args["reason"],
                                      "finding_ids": [...]}"""
    ip = args["src_ip"]
    switch = cfg["lab"]["switch"]
    if ip in state["active_blocks"]:
        return ToolResult({"ok": True, "summary": "already blocked"})

    code, out = _ovs(cfg, ["ovs-ofctl", "add-flow", switch, drop_match(ip) + ",actions=drop"])
    if code != 0:
        return ToolResult.error(f"add-flow failed: {out.strip()[:200]}")
    # Do not trust the exit code alone: read the flow table back and look for it.
    code, dump = _ovs(cfg, ["ovs-ofctl", "dump-flows", switch])
    if code != 0 or not _has_drop_flow(dump, ip):
        return ToolResult.error("flow not installed")

    applied_at = now_iso()
    state["active_blocks"][ip] = {"applied_at": applied_at, "reason": args["reason"],
                                  "finding_ids": list(args.get("finding_ids", []))}
    # applied_at also rides in data so record_response can read the time of THIS call.
    return ToolResult({"ok": True, "summary": f"blocked {ip} on {switch}"},
                      data={"applied_at": applied_at})


def unblock_host(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Not blocked -> error "not blocked". --strict del-flows drop_match(src_ip);
    confirm it is gone from dump-flows; remove from active_blocks."""
    ip = args["src_ip"]
    switch = cfg["lab"]["switch"]
    if ip not in state["active_blocks"]:
        return ToolResult.error("not blocked")

    # --strict makes del-flows match exactly this priority + match, nothing broader.
    code, out = _ovs(cfg, ["ovs-ofctl", "--strict", "del-flows", switch, drop_match(ip)])
    if code != 0:
        return ToolResult.error(f"del-flows failed: {out.strip()[:200]}")
    code, dump = _ovs(cfg, ["ovs-ofctl", "dump-flows", switch])
    if code != 0 or _has_drop_flow(dump, ip):
        # keep the record: the block is (or may still be) active
        return ToolResult.error("flow still present")

    del state["active_blocks"][ip]
    return ToolResult({"ok": True, "summary": f"unblocked {ip}"})


def cleanup_flows(cfg: Mapping[str, Any], state: dict) -> None:
    """End of EVERY run, even a crash (called from controller.run.stop_runtime):
    unblock every src in active_blocks, then delete any priority-100 flow still
    listed by dump-flows (safety net). log_event("cleanup", flows_removed=[...]).
    Never raises: a failed cleanup must not hide the real reason a run ended."""
    removed: list[str] = []
    switch = "?"
    try:
        switch = cfg["lab"]["switch"]
        # 1. the blocks we know about (list() because unblock_host edits the dict)
        for ip in list(state.get("active_blocks", {})):
            try:
                result = unblock_host(cfg, {"src_ip": ip}, state)
                if not result.is_error:
                    removed.append(ip)
            except Exception as exc:
                log_event("error", "response", where="cleanup_flows", src_ip=ip, message=str(exc))
        # 2. safety net: any priority-100 flow still on the switch, known or not
        code, dump = _ovs(cfg, ["ovs-ofctl", "dump-flows", switch])
        if code == 0:
            for ip in _drop_flow_sources(dump):
                code, _ = _ovs(cfg, ["ovs-ofctl", "--strict", "del-flows", switch,
                                     f"priority={BLOCK_PRIORITY},ip,nw_src={ip}"])
                if code == 0 and ip not in removed:
                    removed.append(ip)
    except Exception as exc:
        log_event("error", "response", where="cleanup_flows", message=str(exc))
    log_event("cleanup", "response", switch=switch, flows_removed=removed)

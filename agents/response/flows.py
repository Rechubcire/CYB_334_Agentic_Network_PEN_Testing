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

from typing import Any, Mapping

BLOCK_PRIORITY = 100


def drop_match(src_ip: str) -> str:
    return f"priority={BLOCK_PRIORITY},ip,nw_src={src_ip}"


# ------------------------------------------------------------------- TODO (R3)
def check_block_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """"ok" or a refusal reason: controller.scope.valid_block_source(src_ip), reason not empty."""
    raise NotImplementedError("TODO(R3): check_block_args — Pseudocode §6")


def check_unblock_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """"ok" or a refusal reason: valid_block_source(src_ip) AND src_ip in state["active_blocks"]."""
    raise NotImplementedError("TODO(R3): check_unblock_args — Pseudocode §6")


def block_host(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Already in active_blocks -> ToolResult({"ok": True, "summary": "already blocked"})  (idempotent)
    add-flow drop_match(src_ip) + ",actions=drop"; dump-flows and confirm it is there,
    else ToolResult.error("flow not installed").
    state["active_blocks"][src_ip] = {"applied_at": now_iso(), "reason": args["reason"]}"""
    raise NotImplementedError("TODO(R3): block_host — Pseudocode §12.2")


def unblock_host(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Not blocked -> error "not blocked". --strict del-flows drop_match(src_ip);
    confirm it is gone from dump-flows; remove from active_blocks."""
    raise NotImplementedError("TODO(R3): unblock_host — Pseudocode §12.2")


def cleanup_flows(cfg: Mapping[str, Any], state: dict) -> None:
    """End of EVERY run, even a crash (called from controller.run.stop_runtime):
    unblock every src in active_blocks, then delete any priority-100 flow still
    listed by dump-flows (safety net). log_event("cleanup", flows_removed=[...])."""
    raise NotImplementedError("TODO(R3): cleanup_flows — Pseudocode §12.2")

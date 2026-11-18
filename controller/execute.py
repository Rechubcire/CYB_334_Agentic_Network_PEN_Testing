"""
controller/execute.py — the tool registry and execute(): the ONE gate every
tool call passes through.  (Owner: R4 · Pseudocode §6)

Agents never call a wrapper directly.  An agent's tool request goes:
    agent_loop -> execute(agent, request) -> checks -> handler -> ToolResult

A refusal is NOT a crash: it is logged, counted, and returned to the model as
a normal tool result marked is_error, so the model can adapt (and that
adaptation is itself loggable agentic behavior).

Handlers are referenced as "module:function" strings and imported on first
use, so importing the registry never drags in Mininet or Scapy.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from controller.log import log_event


# ----------------------------------------------------------------- data types
@dataclass
class ToolResult:
    """What a handler returns.  The model only ever sees `summary`."""
    summary: Any                       # small dict/str sent back to the model
    is_error: bool = False
    raw_file: Optional[str] = None     # path under logs/<run_id>/, for the log only
    data: dict = field(default_factory=dict)   # extra fields for the controller (step no., etc.)

    @classmethod
    def error(cls, message: str, **data: Any) -> "ToolResult":
        return cls(summary={"error": message}, is_error=True, data=data)


@dataclass(frozen=True)
class Tool:
    name: str
    handler: str                       # "package.module:function"
    allowed_agents: tuple[str, ...]
    scope_check: Optional[str]         # "package.module:function" or None (read-only tools)
    timeout_key: Optional[str]         # key in cfg["timeouts"]; None = handler decides
    read_only: bool = False


# ------------------------------------------------------------------ registry
# Pseudocode §6 table.  Input schemas (what the model sees) live with each
# agent: agents/attack/tools_schema.py, agents/response/tools_schema.py.
REGISTRY: dict[str, Tool] = {
    "nmap_scan": Tool(
        name="nmap_scan",
        handler="agents.attack.nmap_wrapper:nmap_scan",
        allowed_agents=("attack",),
        scope_check="agents.attack.nmap_wrapper:check_nmap_args",
        timeout_key=None,              # tool_s or slow_scan_s, per scan type
    ),
    "scapy_probe": Tool(
        name="scapy_probe",
        handler="agents.attack.scapy_wrapper:scapy_probe",
        allowed_agents=("attack",),
        scope_check="agents.attack.scapy_wrapper:check_probe_args",
        timeout_key="scapy_s",
    ),
    "block_host": Tool(
        name="block_host",
        handler="agents.response.flows:block_host",
        allowed_agents=("response",),
        scope_check="agents.response.flows:check_block_args",
        timeout_key="flow_s",
    ),
    "unblock_host": Tool(
        name="unblock_host",
        handler="agents.response.flows:unblock_host",
        allowed_agents=("response",),
        scope_check="agents.response.flows:check_unblock_args",
        timeout_key="flow_s",
    ),
    "request_human_approval": Tool(
        name="request_human_approval",
        handler="controller.approval:handle_request_human_approval",
        allowed_agents=("attack", "monitoring", "response"),
        scope_check=None,
        timeout_key=None,              # the gate has its own timeout
    ),
    "get_state_summary": Tool(
        name="get_state_summary",
        handler="controller.state:summary_for",
        allowed_agents=("attack", "monitoring", "response"),
        scope_check=None,
        timeout_key=None,
        read_only=True,
    ),
}

# Test hook: the dry run / tests can point a tool at a fake handler
# without editing REGISTRY:  HANDLER_OVERRIDES["nmap_scan"] = fake_lab.nmap_scan
HANDLER_OVERRIDES: dict[str, Callable] = {}


def resolve(path: str) -> Callable:
    """'pkg.mod:func' -> the function object."""
    module_name, _, func_name = path.partition(":")
    return getattr(importlib.import_module(module_name), func_name)


def handler_for(tool: Tool) -> Callable:
    return HANDLER_OVERRIDES.get(tool.name) or resolve(tool.handler)


def refuse(agent: str, tool: str, args: Any, reason: str, state: dict) -> ToolResult:
    """Log a refusal, count it, and return it to the model as an error result."""
    state["counters"]["refusals"] += 1
    log_event("refusal", agent, tool=tool, args=args, reason=reason)
    return ToolResult.error(f"refused: {reason}", refused=True)


# ------------------------------------------------------------------- TODO (R4)
def execute(cfg: Mapping[str, Any], agent: str, request: Mapping[str, Any], state: dict) -> ToolResult:
    """Run one tool request from an agent.  `request` = {"id", "tool", "args"}.

    Pseudocode §6, in this order — each failed check is `return refuse(...)`:
      1. log_event("tool_request", agent, tool=..., args=...)
      2. tool missing from REGISTRY                 -> refuse "no such tool"
      3. agent not in tool.allowed_agents           -> refuse "tool not allowed for you"
      4. args fail the tool's input schema          -> refuse "bad arguments: ..."
         (required fields, types, enum values — check by hand or with a tiny validator)
      5. tool.scope_check(cfg, args, state) returns a reason string (not "ok") -> refuse reason
      6. counters.tool_calls >= limits.max_steps * 3 -> refuse "run-wide tool budget used up"
      7. needs_approval(...) and tool != request_human_approval:
             ask_operator(...); not approved        -> refuse "denied by operator"
      8. counters.tool_calls += 1; time the call; run handler_for(tool)(cfg, args, state)
         with the timeout; on timeout -> ToolResult.error("timed out after N s");
         on exception -> ToolResult.error("tool failed: ..."), log_event("error", ...)
      9. log_event("tool_result", agent, tool=..., summary=..., raw_file=..., duration_s=...)
     10. return the result (the agent sees result.summary, never raw output)
    """
    raise NotImplementedError("TODO(R4): execute — Pseudocode §6")

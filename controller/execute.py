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
import threading
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from controller.approval import ask_operator, needs_approval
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
# Overrides always use the plain  handler(cfg, args, state)  signature.
HANDLER_OVERRIDES: dict[str, Callable] = {}

# The controller waits this long past a tool's own timeout before giving up on
# it, so a wrapper's own "scan timed out" result (which closes its step
# properly) wins the race against ours.
TIMEOUT_GRACE_S = 10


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


# -------------------------------------------------------- argument validation
_PY_TYPES: dict[str, Any] = {
    "string": str, "integer": int, "number": (int, float), "boolean": bool,
    "array": (list, tuple), "object": Mapping,
}


def _input_schemas() -> dict[str, dict]:
    """tool name -> JSON input schema, from the two agents' tool definitions.
    Imported on first use so importing this module stays cheap."""
    from agents.attack.tools_schema import ATTACK_TOOLS
    from agents.response.tools_schema import RESPONSE_TOOLS
    schemas: dict[str, dict] = {}
    for tool_def in list(ATTACK_TOOLS) + list(RESPONSE_TOOLS):
        schemas[tool_def["name"]] = tool_def["input_schema"]
    return schemas


def validate_args(value: Any, schema: Mapping[str, Any], path: str = "args") -> list[str]:
    """A tiny JSON-Schema subset checker: type, enum, minimum/maximum,
    minItems/maxItems, items, required, properties.  Returns a list of problems
    (empty = valid).  Unknown extra properties are ignored on purpose: the
    handlers only read the fields they know."""
    errors: list[str] = []
    expected = schema.get("type")
    if expected:
        py_type = _PY_TYPES.get(expected)
        ok = py_type is None or isinstance(value, py_type)
        # bool is a subclass of int in Python; a True/False is never a port or a count.
        if expected in ("integer", "number") and isinstance(value, bool):
            ok = False
        if not ok:
            return [f"{path} must be of type {expected}"]
    if "enum" in schema and value not in schema["enum"]:
        return [f"{path} must be one of {list(schema['enum'])}"]
    if expected in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path} must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path} must be <= {schema['maximum']}")
    if expected == "array":
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path} needs at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path} allows at most {schema['maxItems']} item(s)")
        if "items" in schema:
            for i, item in enumerate(value):
                errors += validate_args(item, schema["items"], f"{path}[{i}]")
    if expected == "object":
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"missing required field '{name}'")
        for name, sub in schema.get("properties", {}).items():
            if name in value:
                errors += validate_args(value[name], sub, f"{path}.{name}")
    return errors


# ------------------------------------------------------------ running a tool
class _ToolTimeout(Exception):
    pass


def _run_with_timeout(fn: Callable[[], Any], timeout_s: Optional[float]) -> Any:
    """Run fn(); give up waiting after timeout_s.  No timeout -> plain call.

    Runs in a daemon thread so a hung handler cannot keep the process alive.
    The thread itself cannot be killed — handlers that start subprocesses must
    pass their own timeout (the nmap/Scapy wrappers do); this is the backstop.
    """
    if not timeout_s:
        return fn()
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:      # handed back to the calling thread below
            box["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout_s)
    if worker.is_alive():
        raise _ToolTimeout()
    if "error" in box:
        raise box["error"]
    return box["value"]


def _timeout_for(cfg: Mapping[str, Any], tool: Tool, args: Mapping[str, Any]) -> Optional[float]:
    """Seconds this tool may run, or None for 'the handler decides'."""
    if tool.timeout_key:
        return cfg["timeouts"][tool.timeout_key]
    if tool.name == "nmap_scan":           # per scan type: tool_s or slow_scan_s
        spec = cfg["scan_types"].get(args.get("scan_type"))
        if spec:
            return cfg["timeouts"][spec["timeout_key"]]
    return None


def _call_handler(cfg: Mapping[str, Any], tool: Tool, agent: str,
                  args: Mapping[str, Any], state: dict) -> ToolResult:
    """Call the handler with its own signature and normalize what comes back.

    Most handlers are  handler(cfg, args, state) -> ToolResult.  Two registry
    entries live in other modules with a different shape, adapted here:
      request_human_approval -> handle_request_human_approval(cfg, agent, args, state) -> dict
      get_state_summary      -> summary_for(agent, state) -> str
    """
    override = HANDLER_OVERRIDES.get(tool.name)
    if override is not None:
        raw = override(cfg, args, state)
    else:
        fn = resolve(tool.handler)
        if tool.name == "request_human_approval":
            raw = fn(cfg, agent, args, state)
        elif tool.name == "get_state_summary":
            raw = fn(agent, state)
        else:
            raw = fn(cfg, args, state)
    return raw if isinstance(raw, ToolResult) else ToolResult(summary=raw)


def describe_request(tool: str, args: Mapping[str, Any]) -> str:
    """One line for the approval banner, e.g.  nmap_scan(target=10.0.0.2, scan_type=os_detect)"""
    inner = ", ".join(f"{k}={v}" for k, v in args.items())
    return f"{tool}({inner})"


# --------------------------------------------------------------------- execute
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

    A NotImplementedError from a still-unwritten scope check or handler is NOT
    turned into a refusal: it propagates so main() stops the run with
    "not implemented yet: ..." instead of the model burning its budget on
    refusals nobody can fix.
    """
    tool_name = request.get("tool")
    args = request.get("args")
    if args is None:
        args = {}
    log_event("tool_request", agent, tool=tool_name, args=args)

    # 2. does the tool exist?
    tool = REGISTRY.get(tool_name) if isinstance(tool_name, str) else None
    if tool is None:
        return refuse(agent, str(tool_name), args, "no such tool", state)

    # 3. may this agent use it?
    if agent not in tool.allowed_agents:
        return refuse(agent, tool.name, args, "tool not allowed for you", state)

    # 4. are the arguments well-formed?  (no schema for a registered tool = a bug: fail closed)
    schema = _input_schemas().get(tool.name)
    if schema is None:
        return refuse(agent, tool.name, args, "no input schema for this tool", state)
    errors = validate_args(args, schema)
    if (not errors and tool.name == "request_human_approval"
            and not (args["action"].strip() and args["justification"].strip())):
        errors = ["action and justification must not be empty"]
    if errors:
        return refuse(agent, tool.name, args, "bad arguments: " + "; ".join(errors), state)

    # 5. scope check (Section 4 functions live behind each tool's scope_check)
    if tool.scope_check:
        try:
            reason = resolve(tool.scope_check)(cfg, args, state)
        except NotImplementedError:
            raise
        except Exception as exc:          # a crashing check must never become a "yes"
            log_event("error", agent, where=f"scope_check:{tool.name}", message=str(exc),
                      trace=traceback.format_exc(limit=5))
            return refuse(agent, tool.name, args, f"scope check failed: {exc}", state)
        if reason != "ok":
            return refuse(agent, tool.name, args, str(reason), state)

    # 6. run-wide budget
    if state["counters"]["tool_calls"] >= state["limits"]["max_steps"] * 3:
        return refuse(agent, tool.name, args, "run-wide tool budget used up", state)

    # 7. human approval for intrusive actions (the approval tool itself asks inside its handler)
    if tool.name != "request_human_approval" and needs_approval(cfg, tool.name, args):
        answer = ask_operator(cfg, describe_request(tool.name, args), "agent request", state, agent)
        if not answer.get("approved"):
            return refuse(agent, tool.name, args, "denied by operator", state)

    # 8. run it
    state["counters"]["tool_calls"] += 1
    started = time.monotonic()
    timeout_s = _timeout_for(cfg, tool, args)
    try:
        result = _run_with_timeout(
            lambda: _call_handler(cfg, tool, agent, args, state),
            timeout_s + TIMEOUT_GRACE_S if timeout_s else None,
        )
    except NotImplementedError:
        raise
    except _ToolTimeout:
        result = ToolResult.error(f"timed out after {timeout_s} s")
        log_event("error", agent, where=f"tool:{tool.name}", message=result.summary["error"])
    except Exception as exc:
        result = ToolResult.error(f"tool failed: {exc}")
        log_event("error", agent, where=f"tool:{tool.name}", message=str(exc),
                  trace=traceback.format_exc(limit=5))

    # 9. log it, 10. hand back the summary (never the raw output)
    log_event("tool_result", agent, tool=tool.name, summary=result.summary,
              raw_file=result.raw_file, is_error=result.is_error,
              duration_s=round(time.monotonic() - started, 3))
    return result

"""
agents/attack/nmap_wrapper.py — nmap_scan: the model picks a scan_type NAME,
this wrapper owns the flags.  (Owner: R2 · Pseudocode §10.2, §10.4)

Nothing the model types ever reaches a shell:
    argv = ["nmap", "-n", *SCAN_TYPES[scan_type]["flags"], (-p ports), "-oX", xml, target]
run inside h1 with lab.topology.run_in_host().  `-n` = no DNS (nmap never
tries to leave the lab); `-oX` = XML for agents/attack/nmap_xml.py.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional

from agents.attack.nmap_xml import NmapParseError, merge_hosts, parse_nmap_xml
from agents.attack.scapy_wrapper import finish_step, start_step
from controller.scope import valid_attack_target, valid_ports, valid_sweep_target

# Port states that mean "the probe got no answer" — what a drop flow looks like.
NO_REPLY_STATES = {"filtered", "open|filtered", "no-response"}


# ------------------------------------------------------------------ checks
def check_nmap_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """Scope check called by controller.execute BEFORE the scan runs.
    Return "ok" or a refusal reason the model will read. Uses controller.scope:
      ping_sweep -> valid_sweep_target(target); everything else -> valid_attack_target(target)
      ports given -> valid_ports(ports); scan_type must be in cfg["scan_types"]
    """
    scan_type = args.get("scan_type")
    target = args.get("target")
    if scan_type not in cfg["scan_types"]:
        return f"unknown scan_type {scan_type!r}; use one of {list(cfg['scan_types'])}"

    if scan_type == "ping_sweep":
        if not valid_sweep_target(target, state):
            return (f"{target!r} is not allowed for ping_sweep; use the lab subnet "
                    f"{state['scope']['allowed_cidr']} or one target from {state['scope']['targets']}")
    elif not valid_attack_target(target, state):
        if target == state["scope"].get("attacker"):
            return f"{target} is the attacker itself; pick a target from {state['scope']['targets']}"
        return f"{target!r} is not a lab target; pick one IP from {state['scope']['targets']}"

    ports = args.get("ports")
    if ports is not None:
        if not valid_ports(ports):
            return "ports must be a list of 1-20 port numbers between 1 and 65535"
        spec = cfg["scan_types"][scan_type]
        if not (spec["needs_ports"] or spec["ports_optional"]):
            return f"{scan_type} does not take ports; leave ports out"
    return "ok"


def build_nmap_argv(cfg: Mapping[str, Any], args: Mapping[str, Any], xml_file: str) -> list[str]:
    """['nmap', '-n', *flags, ('-p', '80,22'), '-oX', xml_file, target]. Pure function — test it."""
    spec = cfg["scan_types"][args["scan_type"]]
    argv = ["nmap", "-n", *spec["flags"]]
    ports = args.get("ports")
    if ports:
        argv += ["-p", ",".join(str(int(p)) for p in ports)]
    argv += ["-oX", str(xml_file), str(args["target"])]
    return argv


# ----------------------------------------------------------------- handler
def _run_nmap(cfg: Mapping[str, Any], argv: list[str], timeout_s: float) -> tuple[int, str]:
    """Run nmap inside h1. Split out so tests can swap it for a fake."""
    from lab.topology import get_net, run_in_host
    return run_in_host(get_net(), "h1", argv, timeout_s)


def summarize_hosts(hosts: list[dict], scan_type: str) -> list[dict]:
    """The compact view the model reads: open ports with service/version, plus counts."""
    out = []
    for h in hosts:
        if scan_type == "ping_sweep" and h["status"] != "up":
            continue                    # the down count is reported separately
        row: dict[str, Any] = {"ip": h["ip"], "status": h["status"]}
        if scan_type != "ping_sweep":
            row["open"] = [{"port": p["port"], "service": p["service"], "version": p["version"]}
                           for p in h["ports"] if p["state"] == "open"]
            listed_no_reply = sum(1 for p in h["ports"] if p["state"] in NO_REPLY_STATES)
            extra_no_reply = sum(n for k, n in h.get("extraports", {}).items() if k in NO_REPLY_STATES)
            row["filtered"] = listed_no_reply + extra_no_reply
            row["closed"] = (sum(1 for p in h["ports"] if p["state"] == "closed")
                             + h.get("extraports", {}).get("closed", 0))
        out.append(row)
    return out


def nmap_scan(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Handler for the nmap_scan tool. Returns controller.execute.ToolResult.  (§10.2)"""
    from controller.execute import ToolResult

    scan_type = args["scan_type"]
    spec = cfg["scan_types"][scan_type]
    if spec["needs_ports"] and not args.get("ports"):
        return ToolResult.error(f"{scan_type} needs ports — use ports you already found")

    step = start_step(state, "nmap_scan", args)
    xml_file = Path(state["run_dir"]) / f"step_{step['step']}.xml"
    argv = build_nmap_argv(cfg, args, str(xml_file))
    timeout_s = cfg["timeouts"][spec["timeout_key"]]

    try:
        code, output = _run_nmap(cfg, argv, timeout_s)
    except subprocess.TimeoutExpired:
        return finish_step(step, {"error": f"scan timed out after {timeout_s} s"})
    if not xml_file.exists():
        tail = (output or "").strip().splitlines()[-3:]
        return finish_step(step, {"error": f"nmap failed (exit {code}): {' | '.join(tail)}"})

    try:
        hosts = parse_nmap_xml(str(xml_file), target=args["target"])
    except NmapParseError as exc:
        return finish_step(step, {"error": str(exc)}, raw_file=str(xml_file))

    outcome = infer_outcome(args, hosts, state)          # BEFORE merging: compare to the past
    merge_hosts(state["attack"]["known_hosts"], hosts)
    summary: dict[str, Any] = {"scan_type": scan_type, "target": args["target"],
                               "hosts": summarize_hosts(hosts, scan_type), "outcome": outcome}
    if scan_type == "ping_sweep":
        summary["hosts_down"] = sum(1 for h in hosts if h["status"] != "up")
    return finish_step(step, summary, outcome, raw_file=str(xml_file))


# --------------------------------------------------------- blocked or not
def _port_state(host: Mapping, port: int) -> str:
    """State of one port in a scan result. A port nmap did not list takes the
    host's extraports state when there is only one kind; otherwise 'not scanned'."""
    for p in host.get("ports", []):
        if p["port"] == port:
            return p["state"]
    extra = [k for k, n in host.get("extraports", {}).items() if n]
    return extra[0] if len(extra) == 1 else "not scanned"


def _find(hosts: list[dict], ip: str) -> Optional[dict]:
    return next((h for h in hosts if h["ip"] == ip), None)


def infer_outcome(args: Mapping[str, Any], hosts: list[dict], state: Mapping) -> str:
    """"ok" | "blocked" — from what the scan SAW, never from the controller's
    private knowledge of active blocks. That is what makes adaptation genuine.  (§10.4)

    before = known_hosts entry for the target (every known host for ping_sweep); none -> ok
    ping_sweep and a host that was up is now missing/down -> blocked
    before had open ports and now host down OR every asked port filtered/no reply -> blocked
    else ok
    """
    known = state["attack"]["known_hosts"]
    target = args["target"]

    if args["scan_type"] == "ping_sweep":
        # every known host inside what was swept (the subnet, or just one IP)
        before = known if "/" in target else [k for k in known if k["ip"] == target]
        if not before:
            return "ok"
        for entry in before:
            now = _find(hosts, entry["ip"])
            if now is None or now["status"] != "up":
                return "blocked"
        return "ok"

    before = next((k for k in known if k["ip"] == target), None)
    if before is None or not before["open_ports"]:
        return "ok"                                      # nothing to compare against
    now = _find(hosts, target)
    if now is None or now["status"] != "up":
        return "blocked"

    asked = args.get("ports") or [p["port"] for p in before["open_ports"]]
    states = [_port_state(now, p) for p in asked]
    seen = [s for s in states if s != "not scanned"]
    if seen and all(s in NO_REPLY_STATES for s in seen):
        return "blocked"
    return "ok"

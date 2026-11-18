"""
agents/attack/nmap_wrapper.py — nmap_scan: the model picks a scan_type NAME,
this wrapper owns the flags.  (Owner: R2 · Pseudocode §10.2, §10.4)

Nothing the model types ever reaches a shell:
    argv = ["nmap", "-n", *SCAN_TYPES[scan_type]["flags"], (-p ports), "-oX", xml, target]
run inside h1 with lab.topology.run_in_host().  `-n` = no DNS (nmap never
tries to leave the lab); `-oX` = XML for agents/attack/nmap_xml.py.
"""

from __future__ import annotations

from typing import Any, Mapping


# ------------------------------------------------------------------- TODO (R2)
def check_nmap_args(cfg: Mapping[str, Any], args: Mapping[str, Any], state: Mapping) -> str:
    """Scope check called by controller.execute BEFORE the scan runs.
    Return "ok" or a refusal reason the model will read. Use controller.scope:
      ping_sweep -> valid_sweep_target(target); everything else -> valid_attack_target(target)
      ports given -> valid_ports(ports); scan_type must be in cfg["scan_types"]
    """
    raise NotImplementedError("TODO(R2): check_nmap_args — Pseudocode §6/§10.2")


def build_nmap_argv(cfg: Mapping[str, Any], args: Mapping[str, Any], xml_file: str) -> list[str]:
    """['nmap', '-n', *flags, ('-p', '80,22'), '-oX', xml_file, target]. Pure function — test it."""
    raise NotImplementedError("TODO(R2): build_nmap_argv — Pseudocode §10.2")


def nmap_scan(cfg: Mapping[str, Any], args: Mapping[str, Any], state: dict):
    """Handler for the nmap_scan tool. Returns controller.execute.ToolResult.  (§10.2)

    type needs ports and none given -> ToolResult.error("<scan_type> needs ports — use ports you already found")
    step = start_step(state, "nmap_scan", args)               # scapy_wrapper.py
    xml_file = <run_dir>/step_<n>.xml; run build_nmap_argv(...) IN h1 with the type's timeout
    timeout -> finish_step(step, error "scan timed out")
    hosts = parse_nmap_xml(xml_file); outcome = infer_outcome(args, hosts, state)
    merge_hosts(state["attack"]["known_hosts"], hosts)
    summary = {hosts: ip, up/down, open ports + service + version, filtered count, outcome}
    return finish_step(step, summary, outcome, raw_file=xml_file)
    """
    raise NotImplementedError("TODO(R2): nmap_scan — Pseudocode §10.2")


def infer_outcome(args: Mapping[str, Any], hosts: list[dict], state: Mapping) -> str:
    """"ok" | "blocked" — from what the scan SAW, never from the controller's
    private knowledge of active blocks. That is what makes adaptation genuine.  (§10.4)

    before = known_hosts entry for the target (every known host for ping_sweep); none -> ok
    ping_sweep and a host that was up is now missing/down -> blocked
    before had open ports and now host down OR every asked port filtered/no reply -> blocked
    else ok
    """
    raise NotImplementedError("TODO(R2): infer_outcome — Pseudocode §10.4")

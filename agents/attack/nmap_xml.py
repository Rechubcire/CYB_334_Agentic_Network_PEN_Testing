"""
agents/attack/nmap_xml.py — nmap XML -> host records, and merging them into
state["attack"]["known_hosts"].  (Owner: R2 · Pseudocode §10.3)

No VM needed: develop against tests/samples/*.xml (save real ones from the
manual midpoint scans too).  Uses xml.etree.ElementTree.

Host record:
    {"ip": "10.0.0.2", "status": "up" | "down",
     "ports": [{"port": 80, "proto": "tcp", "state": "open",
                "service": "http" | None, "version": "SimpleHTTPServer 0.6" | None}],
     "extraports": {"filtered": 99, "closed": 0}}

`extraports` is the count of ports nmap did NOT list one by one because they
all shared a state (e.g. 100 filtered ports after a block).  infer_outcome()
uses it: a known port missing from `ports` takes that shared state.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Optional


class NmapParseError(Exception):
    pass


def _version_text(service: Optional[ET.Element]) -> Optional[str]:
    """'SimpleHTTPServer 0.6' from product + version, or None."""
    if service is None:
        return None
    parts = [service.get("product"), service.get("version")]
    text = " ".join(p for p in parts if p)
    return text or None


def _parse_host(host_el: ET.Element) -> Optional[dict]:
    ip = None
    for addr in host_el.findall("address"):
        if addr.get("addrtype") == "ipv4":
            ip = addr.get("addr")
            break
    if ip is None:
        return None
    status_el = host_el.find("status")
    status = status_el.get("state", "down") if status_el is not None else "down"

    ports: list[dict] = []
    extraports: dict[str, int] = {}
    ports_el = host_el.find("ports")
    if ports_el is not None:
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            service_el = port_el.find("service")
            try:
                portid = int(port_el.get("portid", ""))
            except ValueError:
                continue
            ports.append({
                "port": portid,
                "proto": port_el.get("protocol", "tcp"),
                "state": state_el.get("state", "unknown") if state_el is not None else "unknown",
                "service": service_el.get("name") if service_el is not None else None,
                "version": _version_text(service_el),
            })
        for extra in ports_el.findall("extraports"):
            kind = extra.get("state", "unknown")
            try:
                extraports[kind] = extraports.get(kind, 0) + int(extra.get("count", "0"))
            except ValueError:
                pass
    return {"ip": ip, "status": status, "ports": ports, "extraports": extraports}


def parse_nmap_xml(path: str, target: str | None = None) -> list[dict]:
    """Parse one nmap -oX file.  (§10.3)
    - unreadable / not XML -> raise NmapParseError
    - for each <host>: ipv4 <address>, <status state>, every <port> under <ports>
    - version = "product version" joined, or None
    - if runstats say hosts were scanned but none are listed, add
      {"ip": target, "status": "down", "ports": []}  (nmap omits down hosts)
    """
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise NmapParseError(f"could not read nmap XML {path}: {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError(f"{path} is not nmap XML (root <{root.tag}>)")

    hosts = [h for h in (_parse_host(el) for el in root.findall("host")) if h is not None]

    if not hosts and target and "/" not in target:
        hosts_el = root.find("runstats/hosts")
        total = int(hosts_el.get("total", "0")) if hosts_el is not None else 0
        if total > 0:
            hosts.append({"ip": target, "status": "down", "ports": [], "extraports": {}})
    return hosts


def merge_hosts(known: list[dict], hosts: list[dict]) -> None:
    """Merge new results into known_hosts IN PLACE: known_hosts entries look like
    {"ip", "open_ports": [{"port", "service", "version"}]}.
    Add new open ports / update service+version. NEVER delete a known port:
    a scan that now finds nothing is the block signal, not proof the port closed.

    Only hosts seen UP are added, so "in known_hosts" also means "was up once"
    (infer_outcome relies on that for ping sweeps)."""
    by_ip = {entry["ip"]: entry for entry in known}
    for host in hosts:
        entry = by_ip.get(host["ip"])
        if entry is None:
            if host.get("status") != "up":
                continue
            entry = {"ip": host["ip"], "open_ports": []}
            known.append(entry)
            by_ip[host["ip"]] = entry
        ports_by_no = {p["port"]: p for p in entry["open_ports"]}
        for port in host.get("ports", []):
            if port.get("state") != "open":
                continue
            existing = ports_by_no.get(port["port"])
            if existing is None:
                existing = {"port": port["port"], "service": None, "version": None}
                entry["open_ports"].append(existing)
                ports_by_no[port["port"]] = existing
            # never overwrite a known value with "nothing new"
            if port.get("service"):
                existing["service"] = port["service"]
            if port.get("version"):
                existing["version"] = port["version"]
        entry["open_ports"].sort(key=lambda p: p["port"])
    known.sort(key=lambda e: tuple(int(x) for x in e["ip"].split(".")))

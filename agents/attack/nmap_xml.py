"""
agents/attack/nmap_xml.py — nmap XML -> host records, and merging them into
state["attack"]["known_hosts"].  (Owner: R2 · Pseudocode §10.3)

No VM needed: develop against tests/samples/*.xml (save real ones from the
manual midpoint scans too).  Use xml.etree.ElementTree.

Host record:
    {"ip": "10.0.0.2", "status": "up" | "down",
     "ports": [{"port": 80, "proto": "tcp", "state": "open",
                "service": "http" | None, "version": "SimpleHTTPServer 0.6" | None}]}
"""

from __future__ import annotations


class NmapParseError(Exception):
    pass


# ------------------------------------------------------------------- TODO (R2)
def parse_nmap_xml(path: str, target: str | None = None) -> list[dict]:
    """Parse one nmap -oX file.  (§10.3)
    - unreadable / not XML -> raise NmapParseError
    - for each <host>: ipv4 <address>, <status state>, every <port> under <ports>
      (portid, protocol, <state state>, <service name product version>)
    - version = "product version" joined, or None
    - if runstats say hosts were scanned but none are listed, add
      {"ip": target, "status": "down", "ports": []}  (nmap omits down hosts)
    """
    raise NotImplementedError("TODO(R2): parse_nmap_xml — Pseudocode §10.3")


def merge_hosts(known: list[dict], hosts: list[dict]) -> None:
    """Merge new results into known_hosts IN PLACE: known_hosts entries look like
    {"ip", "open_ports": [{"port", "service", "version"}]}.
    Add new open ports / update service+version. NEVER delete a known port:
    a scan that now finds nothing is the block signal, not proof the port closed."""
    raise NotImplementedError("TODO(R2): merge_hosts — Pseudocode §10.3")

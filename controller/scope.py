"""
controller/scope.py — the scope guard.  (Owner: R4 · Pseudocode §4)

THE most important safety function in the project.  Every tool call that names
an address goes through here, and it is enforced in code, never in a prompt.
Build and test this before anything else exists:  pytest tests/test_scope.py

Use the stdlib `ipaddress` module.  Be strict: "h2", "", "10.0.0.256",
"10.0.0.2 " (trailing space) and anything with a "/" except the exact lab
subnet in valid_sweep_target() must all be rejected.

Every function takes the run's `state` and reads state["scope"]:
    {"allowed_cidr": "10.0.0.0/24", "attacker": "10.0.0.1",
     "targets": ["10.0.0.2", "10.0.0.3"]}

Design rule: FAIL CLOSED.  If the scope block itself is missing or malformed,
every question is answered "no" — a broken config must never widen the scope.
"""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Mapping, Optional

MAX_PORTS_PER_CALL = 20

# One dotted-quad part: 1-3 ASCII digits and nothing else.  [0-9] (not \d) so
# other Unicode digits are rejected; \Z (not $) so a trailing newline is rejected.
_OCTET = re.compile(r"[0-9]{1,3}\Z")


def parse_ipv4(text: Any) -> Optional[IPv4Address]:
    """Exactly four dot-separated numbers 0-255 -> IPv4Address, anything else -> None.
    No whitespace stripping, no hostnames, no CIDR."""
    if not isinstance(text, str):
        return None
    parts = text.split(".")
    if len(parts) != 4:
        return None
    octets = []
    for part in parts:
        if not _OCTET.match(part):
            return None
        # "010" is read as octal by some tools, so "10.0.0.010" could mean
        # something different to nmap than it does here.  Refuse leading zeros.
        if len(part) > 1 and part.startswith("0"):
            return None
        value = int(part)
        if value > 255:
            return None
        octets.append(value)
    return IPv4Address(bytes(octets))


# ----------------------------------------------------------------- internals
def _lab_network(state: Mapping) -> Optional[IPv4Network]:
    """The allowed network from the state, or None if it is missing/garbled."""
    try:
        return IPv4Network(state["scope"]["allowed_cidr"], strict=False)
    except (KeyError, TypeError, ValueError):
        return None


def _scope_addr(state: Mapping, key: str) -> Optional[IPv4Address]:
    """state['scope'][key] parsed strictly, or None."""
    try:
        return parse_ipv4(state["scope"][key])
    except (KeyError, TypeError):
        return None


def _target_addrs(state: Mapping) -> Optional[list]:
    """All targets parsed, or None if any entry is missing or unparsable."""
    try:
        raw = state["scope"]["targets"]
        addrs = [parse_ipv4(t) for t in raw]
    except (KeyError, TypeError):
        return None
    return None if any(a is None for a in addrs) else addrs


# ------------------------------------------------------------- public checks
def in_scope(ip: Any, state: Mapping) -> bool:
    """True only if `ip` parses AND is inside state['scope']['allowed_cidr']."""
    addr = parse_ipv4(ip)
    net = _lab_network(state)
    return addr is not None and net is not None and addr in net


def valid_attack_target(ip: Any, state: Mapping) -> bool:
    """In scope AND not the attacker itself."""
    if not in_scope(ip, state):
        return False
    attacker = _scope_addr(state, "attacker")
    return attacker is not None and parse_ipv4(ip) != attacker


def valid_sweep_target(text: Any, state: Mapping) -> bool:
    """ping_sweep may name the exact lab subnet string, or one valid attack target.
    Nothing wider: '10.0.0.0/16' and '0.0.0.0/0' are refused."""
    if not isinstance(text, str):
        return False
    try:
        allowed = state["scope"]["allowed_cidr"]
    except (KeyError, TypeError):
        return False
    if _lab_network(state) is None:
        return False
    return text == allowed or valid_attack_target(text, state)


def valid_block_source(ip: Any, state: Mapping) -> bool:
    """In scope AND not one of the targets (we never block a target host)."""
    if not in_scope(ip, state):
        return False
    targets = _target_addrs(state)
    return targets is not None and parse_ipv4(ip) not in targets


def valid_ports(ports: Any) -> bool:
    """A list of 1..MAX_PORTS_PER_CALL ints, each 1..65535. (bool is not an int here.)"""
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS_PER_CALL:
        return False
    # type(p) is int, not isinstance: isinstance(True, int) is True in Python.
    return all(type(p) is int and 1 <= p <= 65535 for p in ports)

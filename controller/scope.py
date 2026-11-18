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
"""

from __future__ import annotations

from ipaddress import IPv4Address
from typing import Any, Mapping, Optional

MAX_PORTS_PER_CALL = 20


def parse_ipv4(text: Any) -> Optional[IPv4Address]:
    """Exactly four dot-separated numbers 0-255 -> IPv4Address, anything else -> None.
    No whitespace stripping, no hostnames, no CIDR."""
    raise NotImplementedError("TODO(R4): parse_ipv4 — Pseudocode §4")


def in_scope(ip: Any, state: Mapping) -> bool:
    """True only if `ip` parses AND is inside state['scope']['allowed_cidr']."""
    raise NotImplementedError("TODO(R4): in_scope — Pseudocode §4")


def valid_attack_target(ip: Any, state: Mapping) -> bool:
    """In scope AND not the attacker itself."""
    raise NotImplementedError("TODO(R4): valid_attack_target — Pseudocode §4")


def valid_sweep_target(text: Any, state: Mapping) -> bool:
    """ping_sweep may name the exact lab subnet string, or one valid attack target.
    Nothing wider: '10.0.0.0/16' and '0.0.0.0/0' are refused."""
    raise NotImplementedError("TODO(R4): valid_sweep_target — Pseudocode §4")


def valid_block_source(ip: Any, state: Mapping) -> bool:
    """In scope AND not one of the targets (we never block a target host)."""
    raise NotImplementedError("TODO(R4): valid_block_source — Pseudocode §4")


def valid_ports(ports: Any) -> bool:
    """A list of 1..MAX_PORTS_PER_CALL ints, each 1..65535. (bool is not an int here.)"""
    raise NotImplementedError("TODO(R4): valid_ports — Pseudocode §4")

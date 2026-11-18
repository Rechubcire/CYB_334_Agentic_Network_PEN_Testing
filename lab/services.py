"""
lab/services.py — target services inside h2 and h3.  (Owner: R1 · Pseudocode §8)

Plain targets, no vulnerable software: something for scans to find and adapt
to.  We never exploit anything.

WHY THE HEALTH CHECK RUNS FROM h1: it proves the attacker can actually reach
every service before the first scan.  Without it, a dead sshd looks like
"Snort missed the scan" in the results.
"""

from __future__ import annotations

from typing import Any, Mapping

# Data, not logic: what runs where.  `argv` runs inside `host`.
SERVICES = [
    {"host": "h2", "port": 80,   "name": "http",
     "prep": None,
     "argv": ["python3", "-m", "http.server", "80"]},
    {"host": "h3", "port": 22,   "name": "ssh",
     "prep": ["mkdir", "-p", "/run/sshd"],
     "argv": ["/usr/sbin/sshd", "-D"]},          # -D: stay in foreground so we own the pid
    {"host": "h3", "port": 8080, "name": "listener",
     "prep": None,
     "argv": ["nc", "-lk", "8080"]},
]


# ------------------------------------------------------------------- TODO (R1)
def start_services(cfg: Mapping[str, Any], net) -> list[dict]:
    """Start every SERVICES entry in its host in the background, remember the
    processes for stop_services(), then return health_check(cfg, net)."""
    raise NotImplementedError("TODO(R1): start_services — Pseudocode §8")


def health_check(cfg: Mapping[str, Any], net) -> list[dict]:
    """From h1: TCP connect to each service (5 s limit). Any failure ->
    raise RuntimeError("service down: ..."). Return [(service, ok), ...] for lab_up."""
    raise NotImplementedError("TODO(R1): health_check — Pseudocode §8")


def stop_services(net) -> None:
    """Stop every remembered process: terminate, wait briefly, then kill."""
    raise NotImplementedError("TODO(R1): stop_services — Pseudocode §8")

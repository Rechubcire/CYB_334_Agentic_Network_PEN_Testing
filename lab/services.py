"""
lab/services.py — target services inside h2 and h3.  (Owner: R1 · Pseudocode §8)

Plain targets, no vulnerable software: something for scans to find and adapt
to.  We never exploit anything.

WHY THE HEALTH CHECK RUNS FROM h1: it proves the attacker can actually reach
every service before the first scan.  Without it, a dead sshd looks like
"Snort missed the scan" in the results.
"""

from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

from controller.log import log_event
from lab.topology import host_ips, run_in_host

# Data, not logic: what runs where.  `argv` runs inside `host`.
SERVICES = [
    {"host": "h2", "port": 80,   "name": "http",
     "prep": None,
     # {webroot}: a private folder holding one page.  Without --directory the
     # server would publish the working directory (this repo, .env included).
     "argv": ["python3", "-m", "http.server", "80", "--directory", "{webroot}"]},
    {"host": "h3", "port": 22,   "name": "ssh",
     "prep": ["mkdir", "-p", "/run/sshd"],
     "argv": ["/usr/sbin/sshd", "-D"]},          # -D: stay in foreground so we own the pid
    {"host": "h3", "port": 8080, "name": "listener",
     "prep": None,
     "argv": ["nc", "-lk", "8080"]},
]


# ------------------------------------------------------------------ settings
HEALTH_TIMEOUT_S = 5       # per service: how long h1 keeps trying to connect (Pseudocode §8)
HEALTH_RETRY_S = 0.25      # pause between connect attempts while a service is still binding
PREP_TIMEOUT_S = 10        # a `prep` command (mkdir) must finish within this
STOP_WAIT_S = 2            # polite terminate, then this long before kill

# Processes started by start_services(), as (service name, Popen).  Module
# level on purpose: stop_services(net) only receives the network, and the
# live handles cannot live in the JSON state.
_RUNNING: list[tuple[str, subprocess.Popen]] = []
_WEBROOT: tempfile.TemporaryDirectory | None = None

INDEX_HTML = "<html><body><h1>CYB 334 lab web server</h1></body></html>"


def _expand(argv: list[str], webroot: str) -> list[str]:
    """Fill the {webroot} placeholder.  Plain replace, not str.format, so a
    stray brace in some future argument cannot raise."""
    return [a.replace("{webroot}", webroot) for a in argv]


def start_services(cfg: Mapping[str, Any], net) -> list[dict]:
    """Start every SERVICES entry in its host in the background, remember the
    processes for stop_services(), then return health_check(cfg, net)."""
    global _WEBROOT
    stop_services(net)                     # never stack a second set on a first one
    _WEBROOT = tempfile.TemporaryDirectory(prefix="lab_web_")
    Path(_WEBROOT.name, "index.html").write_text(INDEX_HTML, encoding="utf-8")

    for svc in SERVICES:
        if svc["prep"]:
            # e.g. mkdir -p /run/sshd — sshd refuses to start without it
            run_in_host(net, svc["host"], list(svc["prep"]), PREP_TIMEOUT_S)
        argv = _expand(svc["argv"], _WEBROOT.name)
        # Host.popen = argv list run inside the host's namespace (no shell).
        # DEVNULL: nobody reads these pipes, and a full pipe would stall the service.
        proc = net.get(svc["host"]).popen(argv, stdin=subprocess.DEVNULL,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _RUNNING.append((svc["name"], proc))
        log_event("lab_up", phase="service_started", service=svc["name"], host=svc["host"],
                  port=svc["port"], pid=getattr(proc, "pid", None))
    return health_check(cfg, net)


def _reachable(net, ip: str, port: int) -> bool:
    """True if h1 can open a TCP connection to ip:port within HEALTH_TIMEOUT_S."""
    deadline = time.monotonic() + HEALTH_TIMEOUT_S
    while True:
        # nc -z: connect and close, send nothing.  -w: per-attempt timeout.
        code, _ = run_in_host(net, "h1", ["nc", "-z", "-w", "1", ip, str(port)],
                              HEALTH_TIMEOUT_S + 2)
        if code == 0:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(HEALTH_RETRY_S)


def health_check(cfg: Mapping[str, Any], net) -> list[dict]:
    """From h1: TCP connect to each service (5 s limit). Any failure ->
    raise RuntimeError("service down: ..."). Return [(service, ok), ...] for lab_up."""
    ips = host_ips(cfg)
    table = [{"service": svc["name"], "host": svc["host"], "port": svc["port"],
              "ok": _reachable(net, ips[svc["host"]], svc["port"])}
             for svc in SERVICES]
    down = [f"{row['service']} ({ips[row['host']]}:{row['port']})" for row in table if not row["ok"]]
    if down:
        raise RuntimeError("service down: " + ", ".join(down))
    log_event("lab_up", phase="services_healthy", services=table)
    return table


def stop_services(net) -> None:
    """Stop every remembered process: terminate, wait briefly, then kill."""
    global _WEBROOT
    procs = list(_RUNNING)
    _RUNNING.clear()
    for name, proc in procs:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=STOP_WAIT_S)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=STOP_WAIT_S)
        except Exception as exc:           # one stuck service must not leave the others running
            log_event("error", where="stop_services", service=name, message=str(exc))
    if _WEBROOT is not None:
        _WEBROOT.cleanup()
        _WEBROOT = None

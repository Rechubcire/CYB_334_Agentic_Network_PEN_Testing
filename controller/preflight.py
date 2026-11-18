"""
controller/preflight.py — environment checks before every run.  (Owner: R4 · Pseudocode §16.2)

Prints one PASS / FAIL / SKIP line per check and aborts on the first FAIL, with
the fix in the message.  Most checks are skipped in --dry-run so the loop can
be tested on any laptop.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from controller.log import log_event


class PreflightError(Exception):
    pass


@dataclass
class CheckResult:
    name: str
    status: str          # PASS | FAIL | SKIP
    detail: str = ""


def _run(argv: list[str], timeout: int = 15) -> subprocess.CompletedProcess:
    # argument list, never a shell string
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


# ----------------------------------------------------------------- the checks
def check_root(cfg) -> CheckResult:
    if os.geteuid() == 0:
        return CheckResult("root", "PASS")
    return CheckResult("root", "FAIL", "Mininet needs root: sudo .venv/bin/python -m controller")


def check_mininet_ovs(cfg) -> CheckResult:
    if importlib.util.find_spec("mininet") is None:
        return CheckResult("mininet+ovs", "FAIL",
                           "mininet not importable: recreate venv with --system-site-packages")
    if shutil.which("ovs-vsctl") is None:
        return CheckResult("mininet+ovs", "FAIL", "Open vSwitch not installed: apt install openvswitch-switch")
    try:
        out = _run(["systemctl", "is-active", "openvswitch-switch"])
        if out.stdout.strip() != "active":
            return CheckResult("mininet+ovs", "FAIL",
                               "start it: sudo systemctl enable --now openvswitch-switch")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult("mininet+ovs", "FAIL", f"could not query OVS service: {exc}")
    return CheckResult("mininet+ovs", "PASS")


def check_leftovers(cfg) -> CheckResult:
    try:
        out = _run(["ip", "-o", "link", "show"])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult("leftovers", "FAIL", f"ip link failed: {exc}")
    switch = cfg["lab"]["switch"]
    stale = [l.split(":")[1].strip().split("@")[0] for l in out.stdout.splitlines()
             if f" {switch}-eth" in l]
    if stale:
        return CheckResult("leftovers", "FAIL",
                           f"old lab interfaces {stale}: run sudo lab/reset_lab.sh")
    return CheckResult("leftovers", "PASS")


def check_snort(cfg) -> CheckResult:
    binary = cfg["snort"]["binary"]
    if shutil.which(binary) is None:
        return CheckResult("snort", "FAIL", "snort not found: build Snort 3 (Setup Guide Step 3)")
    try:
        version = _run([binary, "-V"])
        text = version.stdout + version.stderr
        if "Version 3." not in text:
            return CheckResult("snort", "FAIL", "snort is not 3.x (apt gives Snort 2): build from source")
        daqs = _run([binary, "--daq-list"])
        if "afpacket" not in (daqs.stdout + daqs.stderr):
            return CheckResult("snort", "FAIL", "DAQ afpacket missing: rebuild libdaq, then sudo ldconfig")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult("snort", "FAIL", str(exc))
    # config test lives with R1's runner
    try:
        from ids.snort_runner import config_test
        config_test(cfg)
    except NotImplementedError:
        return CheckResult("snort", "SKIP", "binary OK; config_test() not implemented yet (R1)")
    except Exception as exc:
        return CheckResult("snort", "FAIL", f"config test failed: {exc}")
    return CheckResult("snort", "PASS")


def check_tools(cfg) -> CheckResult:
    missing = []
    if shutil.which("nmap") is None:
        missing.append("nmap (apt install nmap)")
    if importlib.util.find_spec("scapy") is None:
        missing.append("scapy (apt install python3-scapy)")
    if shutil.which("ovs-ofctl") is None:
        missing.append("ovs-ofctl (apt install openvswitch-switch)")
    if missing:
        return CheckResult("nmap/scapy", "FAIL", "missing: " + ", ".join(missing))
    return CheckResult("nmap/scapy", "PASS")


def check_env(cfg) -> CheckResult:
    # load_config already refused an empty key / model; this just reports it.
    if cfg["flags"]["dry_run"]:
        return CheckResult(".env", "SKIP", "dry run: no key needed")
    if not Path(cfg["paths"]["env_file"]).exists():
        return CheckResult(".env", "FAIL", "no .env: cp .env.example .env and fill it in")
    return CheckResult(".env", "PASS",
                       f"provider={cfg['flags'].get('provider', 'anthropic')} model={cfg['flags']['model']}")


def check_logs(cfg) -> CheckResult:
    logs = Path(cfg["paths"]["logs_dir"])
    try:
        logs.mkdir(parents=True, exist_ok=True)
        probe = logs / ".preflight_write_test"
        probe.write_text("ok")
        probe.unlink()
    except OSError as exc:
        return CheckResult("logs/", "FAIL", f"not writable: {exc}")
    return CheckResult("logs/", "PASS")


def check_api(cfg) -> CheckResult:
    if not cfg["flags"]["check_api"]:
        return CheckResult("api", "SKIP", "use --check-api to test the key")
    if cfg["flags"]["dry_run"]:
        return CheckResult("api", "SKIP", "dry run")
    try:
        from controller.llm import ping
        ping(cfg)
    except Exception as exc:
        provider = cfg["flags"].get("provider", "anthropic")
        return CheckResult("api", "FAIL", f"check the {provider} API key / model name / network: {exc}")
    return CheckResult("api", "PASS", cfg["flags"].get("provider", "anthropic"))


# (check, runs in dry run?)
CHECKS: list[tuple[Callable[[Any], CheckResult], bool]] = [
    (check_root, False),
    (check_mininet_ovs, False),
    (check_leftovers, False),
    (check_snort, False),
    (check_tools, False),
    (check_env, True),
    (check_logs, True),
    (check_api, True),
]


def run_preflight(cfg: Mapping[str, Any]) -> list[CheckResult]:
    dry = cfg["flags"]["dry_run"]
    results = []
    for check, in_dry_run in CHECKS:
        if dry and not in_dry_run:
            result = CheckResult(check.__name__.replace("check_", ""), "SKIP", "dry run")
        else:
            result = check(cfg)
        results.append(result)
        print(f"  preflight  {result.status:<4}  {result.name:<12} {result.detail}")
        if result.status == "FAIL":
            break
    log_event("run_start", phase="preflight",
              preflight=[r.__dict__ for r in results])
    failed = [r for r in results if r.status == "FAIL"]
    if failed:
        raise PreflightError(f"{failed[0].name}: {failed[0].detail}")
    return results

"""
ids/snort_runner.py — config test, start, health, stop for Snort 3.
(Owner: R1 · Pseudocode §9.2)

Snort runs in the VM's root namespace, listening on h1's switch port
(cfg lab.ids_port = s1-eth1), so every probe from the attacker crosses it.
Start it AFTER Mininet, or the interface does not exist yet.
"""

from __future__ import annotations

from typing import Any, Mapping


def snort_argv(cfg: Mapping[str, Any], run_dir: str | None = None, test_only: bool = False) -> list[str]:
    """The one place the Snort command line is built (argument list, never a shell string).

    R1: verify every flag on the pinned build (`snort --help-options`):
      -R <rules>   adds ids/local.rules to the default policy
      --lua <chunk> runs our overrides after the stock config
      -k none      ignore bad checksums — virtual NICs offload checksums, and
                   Snort otherwise silently drops those packets (common
                   "Snort sees nothing" cause)
      -U           UTC timestamps in alerts (we store everything in UTC)
      -A alert_json  select the JSON logger configured in ids/snort.lua
    """
    s = cfg["snort"]
    argv = [s["binary"], "-c", s["stock_config"], "-R", s["rules"],
            "--lua", f"dofile('{s['overrides']}')"]
    if test_only:
        return argv + ["-T"]
    if run_dir is None:
        raise ValueError("run_dir is required to start Snort")
    return argv + ["-i", cfg["lab"]["ids_port"], "-l", str(run_dir),
                   "-A", "alert_json", "-k", "none", "-U"]


# ------------------------------------------------------------------- TODO (R1)
def config_test(cfg: Mapping[str, Any]) -> None:
    """Run snort_argv(cfg, test_only=True) with a 30 s limit.
    Non-zero exit -> raise RuntimeError("snort config error: <last 20 lines>")."""
    raise NotImplementedError("TODO(R1): config_test — Pseudocode §9.2")


def start_snort(cfg: Mapping[str, Any], run_dir: str):
    """Start Snort in the background, output to <run_dir>/snort.log.
    Wait until snort.log shows packet processing started (timeouts.snort_start_s);
    if it never does or the process exited -> raise RuntimeError("snort did not start").
    log_event("snort_up", pid=..., interface=...). Return the Popen."""
    raise NotImplementedError("TODO(R1): start_snort — Pseudocode §9.2")


def snort_alive(proc) -> bool:
    """True while the process has not exited."""
    raise NotImplementedError("TODO(R1): snort_alive — Pseudocode §9.2")


def stop_snort(proc) -> None:
    """SIGINT (lets Snort flush alerts), wait up to 5 s, then kill. log_event("snort_down")."""
    raise NotImplementedError("TODO(R1): stop_snort — Pseudocode §9.2")

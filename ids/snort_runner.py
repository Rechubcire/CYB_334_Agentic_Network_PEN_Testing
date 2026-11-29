"""
ids/snort_runner.py — config test, start, health, stop for Snort 3.
(Owner: R1 · Pseudocode §9.2)

Snort runs in the VM's root namespace, listening on h1's switch port
(cfg lab.ids_port = s1-eth1), so every probe from the attacker crosses it.
Start it AFTER Mininet, or the interface does not exist yet.
"""

from __future__ import annotations

import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping

from controller.log import log_event

CONFIG_TEST_TIMEOUT_S = 30     # Pseudocode §9.2
STOP_WAIT_S = 5                # after SIGINT, before kill (Pseudocode §9.2)
# Printed by Snort 3 once the DAQ is open and packets are being read.
# R1: confirm the exact wording with `snort ... -i s1-eth1` on the pinned build.
READY_MARKER = "Commencing packet processing"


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


def config_test(cfg: Mapping[str, Any]) -> None:
    """Run snort_argv(cfg, test_only=True) with a 30 s limit.
    Non-zero exit -> raise RuntimeError("snort config error: <last 20 lines>").

    This is the CORRECT way to validate our setup: it loads the stock config,
    adds ids/local.rules (-R) and runs ids/snort.lua on top (--lua), exactly as
    start_snort does, then -T (the README shows the same command).  `snort -c ids/snort.lua -T` would test
    our overrides ALONE, without the stock config they depend on."""
    argv = snort_argv(cfg, test_only=True)
    try:
        # Snort prints config errors on stderr, so both streams go in the message
        done = subprocess.run(argv, capture_output=True, text=True,
                              timeout=CONFIG_TEST_TIMEOUT_S)
    except FileNotFoundError:
        raise RuntimeError(f"snort config error: {argv[0]!r} not found") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"snort config error: -T did not finish in {CONFIG_TEST_TIMEOUT_S} s") from None
    if done.returncode != 0:
        tail = ((done.stdout or "") + (done.stderr or "")).strip().splitlines()[-20:]
        raise RuntimeError("snort config error: " + "\n".join(tail))


def _log_has_marker(path: Path) -> bool:
    try:
        return READY_MARKER in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def start_snort(cfg: Mapping[str, Any], run_dir: str):
    """Start Snort in the background, output to <run_dir>/snort.log.
    Wait until snort.log shows packet processing started (timeouts.snort_start_s);
    if it never does or the process exited -> raise RuntimeError("snort did not start").
    log_event("snort_up", pid=..., interface=...). Return the Popen."""
    argv = snort_argv(cfg, run_dir=run_dir)
    # stdout to a FILE is block-buffered, so the "Commencing packet processing"
    # line could sit in Snort's buffer.  stdbuf -oL makes it line-buffered; it
    # execs Snort, so proc.pid is Snort's own pid.  Skipped if stdbuf is missing.
    if shutil.which("stdbuf"):
        argv = ["stdbuf", "-oL", "-eL"] + argv
    log_path = Path(run_dir) / "snort.log"
    log_fh = open(log_path, "ab")
    try:
        # start_new_session: Snort gets its own process group, so the terminal's
        # Ctrl-C does not kill it before the controller has finished its last step;
        # stop_snort() ends it deliberately.
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log_fh,
                                stderr=subprocess.STDOUT, start_new_session=True)
    except OSError as exc:
        log_fh.close()
        raise RuntimeError(f"snort did not start: {exc}") from exc
    proc.snort_log_file = log_fh      # closed in stop_snort

    deadline = time.monotonic() + cfg["timeouts"]["snort_start_s"]
    while True:
        if proc.poll() is not None:
            break                      # exited: fall through to the error below
        if _log_has_marker(log_path):
            log_event("snort_up", pid=proc.pid, interface=cfg["lab"]["ids_port"])
            return proc
        if time.monotonic() >= deadline:
            break
        time.sleep(0.2)

    # Failure: do not leave a half-started Snort behind.
    stop_snort(proc)
    raise RuntimeError(f"snort did not start (see {log_path})")


def snort_alive(proc) -> bool:
    """True while the process has not exited."""
    return proc is not None and proc.poll() is None


def stop_snort(proc) -> None:
    """SIGINT (lets Snort flush alerts), wait up to 5 s, then kill. log_event("snort_down")."""
    forced = False
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)         # Snort flushes and closes alert_json.txt on SIGINT
        try:
            proc.wait(timeout=STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            forced = True
            proc.kill()
            proc.wait()
    log_file = getattr(proc, "snort_log_file", None)
    if log_file is not None:
        log_file.close()
    log_event("snort_down", returncode=proc.returncode, forced=forced)

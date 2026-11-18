"""
controller/run.py — main(): the run's lifecycle, and run_cycles(): the loop.
(Owner: R4 · Pseudocode §13.2–13.3)

The controller is plain Python, no LLM.  It starts the lab, runs the agents in
a cycle, and is the only code allowed to run a tool.

Lifecycle (main):
    checks -> config -> state + log -> preflight -> [lab -> services -> snort
    -> run_cycles] -> FINALLY: flows removed, snort stopped, lab stopped,
    metrics, report, state saved, run_end logged.

The FINALLY block always runs, even after Ctrl-C or a crash, and each cleanup
step is isolated so one failure cannot skip the others.

Skeleton note: pieces that are still TODO raise NotImplementedError.  main()
catches that and ends the run cleanly with stop reason "not implemented yet:
...", so `python -m controller --dry-run` already exercises config, state,
log, preflight and cleanup end to end — and tells you what to build next.
"""

from __future__ import annotations

import signal
import subprocess
import sys
import time
import traceback
from typing import Any, Callable, Mapping

from config.loader import ConfigError, all_secrets, load_config
from config.settings import REPO_ROOT
from controller.llm import BudgetExceeded, LLMFatal, LLMUnavailable
from controller.log import close_log, current_log_path, log_event, open_log
from controller.preflight import PreflightError, run_preflight
from controller.state import new_state, save_state, state_path


# ------------------------------------------------------------------ helpers
def git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT,
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def _safe(name: str, fn: Callable, *args: Any) -> Any:
    """Run one cleanup / wrap-up step; log and continue on any failure."""
    try:
        return fn(*args)
    except NotImplementedError as exc:
        log_event("error", where=name, message=f"not implemented yet: {exc}")
    except Exception as exc:
        log_event("error", where=name, message=str(exc), trace=traceback.format_exc(limit=5))
    return None


def _install_signal_handlers(state: dict) -> dict:
    """First Ctrl-C asks the loop to stop after the current step; a second one
    forces it (KeyboardInterrupt), and the finally block still cleans up.
    Returns the previous handlers so main() can restore them."""
    def handler(signum, _frame):
        if state.get("stop") == "interrupted":
            raise KeyboardInterrupt
        state["stop"] = "interrupted"
        print("\n[controller] stopping after this step (Ctrl-C again to force)")
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, handler)
    return previous


# --------------------------------------------------------------------- main
def main(args: Any) -> int:
    import os

    if not getattr(args, "dry_run", False) and os.geteuid() != 0:
        print("ABORT: Mininet needs root: sudo .venv/bin/python -m controller", file=sys.stderr)
        return 2

    try:
        cfg = load_config(args)
    except ConfigError as exc:
        print(f"ABORT: config error: {exc}", file=sys.stderr)
        return 2

    state = new_state(cfg)
    open_log(state["run_id"], cfg["paths"]["logs_dir"], secrets=all_secrets(cfg))
    log_event("run_start", flags=dict(cfg["flags"]), provider=cfg["flags"]["provider"],
              model=cfg["flags"]["model"],
              git_commit=git_commit(),
              config={"lab": dict(cfg["lab"]), "limits": dict(cfg["limits"])})

    try:
        run_preflight(cfg)
    except PreflightError as exc:
        log_event("error", where="preflight", message=str(exc))
        log_event("run_end", stop_reason=f"preflight failed: {exc}")
        save_state(state)
        close_log()
        print(f"ABORT: preflight failed: {exc}", file=sys.stderr)
        return 2

    previous_handlers = _install_signal_handlers(state)
    runtime: dict[str, Any] = {"net": None, "snort": None, "reader": None, "llm": None}

    try:
        start_runtime(cfg, state, runtime)
        run_cycles(cfg, state, runtime)
        if not state["stop"]:
            state["stop"] = "loop returned"
    except NotImplementedError as exc:
        state["stop"] = f"not implemented yet: {exc}"
    except BudgetExceeded:
        state["stop"] = "token budget used up"
    except LLMUnavailable:
        state["stop"] = "LLM API unavailable"
    except LLMFatal as exc:
        state["stop"] = f"LLM fatal error: {exc}"
    except KeyboardInterrupt:
        state["stop"] = "interrupted (forced)"
    except Exception as exc:
        state["stop"] = f"crash: {exc}"
        log_event("error", where="main", message=str(exc), trace=traceback.format_exc(limit=8))
    finally:
        stop_runtime(cfg, state, runtime)
        from controller.metrics import compute_metrics
        from controller.report import save_sample_run, write_report
        _safe("compute_metrics", compute_metrics, state)
        _safe("write_report", write_report, state)
        if cfg["flags"].get("llm_report"):
            # after the markdown report, so a failure here can never cost us that one
            from agents.report.agent import write_llm_report
            _safe("write_llm_report", write_llm_report, cfg, state, runtime.get("llm"))
        save_state(state)
        log_event("run_end", stop_reason=state["stop"], metrics=state.get("metrics", {}))
        if cfg["flags"]["save_sample"]:
            _safe("save_sample_run", save_sample_run, cfg, state)
        log_path = current_log_path()
        close_log()
        for sig, old in previous_handlers.items():
            signal.signal(sig, old)
        print(f"\nrun {state['run_id']} ended: {state['stop']}")
        print(f"  log:   {log_path}")
        print(f"  state: {state_path(state)}")

    return 1 if str(state["stop"]).startswith(("crash", "LLM fatal")) else 0


# ------------------------------------------------------------ runtime pieces
def start_runtime(cfg: Mapping[str, Any], state: dict, runtime: dict) -> None:
    """Bring up everything a run needs and put the handles in `runtime`.

    Real run (Pseudocode §13.2):
        runtime["net"]    = lab.topology.start_lab(cfg)
        lab.services.start_services(runtime["net"])
        ids.snort_runner.config_test(cfg)
        runtime["snort"]  = ids.snort_runner.start_snort(cfg, state["run_dir"])
        runtime["reader"] = ids.alerts.AlertReader(<run_dir>/alert_json.txt)

    Dry run (Pseudocode §17.1): the same slots, filled with tests.fakes
    FakeLab / FakeSnort / FakeLLM, and the tool registry pointed at the fakes.
    """
    if cfg["flags"]["dry_run"]:
        from tests.fakes import build_dry_run_runtime
        build_dry_run_runtime(cfg, state, runtime)
        return

    from ids.alerts import AlertReader
    from ids.snort_runner import config_test, start_snort
    from lab.services import start_services
    from lab.topology import set_net, start_lab

    runtime["net"] = start_lab(cfg)
    set_net(runtime["net"])            # so the nmap/Scapy handlers can run "IN h1"
    start_services(cfg, runtime["net"])
    config_test(cfg)
    runtime["snort"] = start_snort(cfg, state["run_dir"])
    runtime["reader"] = AlertReader.for_run(cfg, state["run_dir"])


def stop_runtime(cfg: Mapping[str, Any], state: dict, runtime: dict) -> None:
    """Always called from main()'s finally. Order matters: flows first (so the
    lab is never left with a stale drop rule), then Snort, then Mininet."""
    from agents.response.flows import cleanup_flows
    from ids.snort_runner import stop_snort
    from lab.topology import stop_lab

    if runtime.get("net") is not None:
        _safe("cleanup_flows", cleanup_flows, cfg, state)
    if runtime.get("snort") is not None:
        _safe("stop_snort", stop_snort, runtime["snort"])
    if runtime.get("net") is not None:
        _safe("stop_lab", stop_lab, runtime["net"])
        from lab.topology import set_net
        set_net(None)
    log_event("cleanup", active_blocks_left=list(state["active_blocks"].keys()))


def _flush_wait(cfg: Mapping[str, Any]) -> None:
    """Give Snort a moment to write the alerts the last step caused.
    Skipped in a dry run: the fake Snort writes its alerts instantly."""
    if not cfg["flags"]["dry_run"]:
        time.sleep(cfg["timeouts"]["snort_flush_s"])


def run_cycles(cfg: Mapping[str, Any], state: dict, runtime: dict) -> None:
    """One cycle per attack step: ATTACK -> MONITOR -> RESPOND.  (Pseudocode §13.3)

    WHILE state["stop"] is None:
        cycles += 1
        IF counters.steps >= limits.max_steps: stop = "step budget used up"
        IF cycles > 2 * max_steps:             stop = "too many cycles without a step"
        result = agents.attack.agent.attack_turn(cfg, state)
        IF result.done: stop = "attack agent finished: " + why
        IF result.step: log_event("block_truth", ...)          # ground truth, §10.4
        sleep timeouts.snort_flush_s
        new = agents.monitoring.tick.monitoring_tick(cfg, runtime["reader"], state)
        IF new AND flags.response_enabled: agents.response.agent.response_turn(cfg, new, state)
        IF snort died: restart once, second death -> stop = "IDS down"
        save_state(state)
    # catch alerts from the last step before shutting down
    sleep snort_flush_s; one more monitoring_tick (+ response_turn)

    block_truth fields (read back by controller/metrics.py):
        step         the attack step number
        inferred     the outcome the attack tool reported ("ok" | "blocked" | "error")
        block_active True if the attacker really had a drop flow when the step ran
                     (the Response Agent only acts AFTER the monitoring tick, so
                     the state's active_blocks right after attack_turn is the
                     state the step ran under)
    """
    # imported here so `import controller.run` works before the agents exist
    from agents.attack.agent import attack_turn
    from agents.monitoring.tick import monitoring_tick
    from agents.response.agent import response_turn

    llm = runtime.get("llm")                      # a FakeLLM in --dry-run, else None
    max_steps = state["limits"]["max_steps"]
    attacker = state["scope"]["attacker"]
    snort_restarts = 0
    cycles = 0

    def monitor_and_respond() -> None:
        new = monitoring_tick(cfg, runtime["reader"], state, llm)
        if new and state["flags"]["response_enabled"]:
            response_turn(cfg, new, state, llm)

    while state["stop"] is None:
        cycles += 1
        if state["counters"]["steps"] >= max_steps:
            state["stop"] = "step budget used up"
            break
        if cycles > 2 * max_steps:                # e.g. every call refused: no step ever happens
            state["stop"] = "too many cycles without a step"
            break

        result = attack_turn(cfg, state, llm)
        if result.get("done"):
            state["stop"] = "attack agent finished: " + str(result.get("why") or "no reason given")
            break

        step = result.get("step")
        if step:
            log_event("block_truth", step=step.get("step"), inferred=step.get("outcome"),
                      block_active=attacker in state["active_blocks"])

        _flush_wait(cfg)
        monitor_and_respond()

        # A real Snort can die; a dry run has no process to check.
        if not cfg["flags"]["dry_run"] and runtime.get("snort") is not None:
            from ids.snort_runner import snort_alive, start_snort
            if not snort_alive(runtime["snort"]):
                if snort_restarts >= 1:
                    state["stop"] = "IDS down"
                    break
                log_event("error", where="run_cycles", message="snort died; restarting it once")
                runtime["snort"] = start_snort(cfg, state["run_dir"])
                snort_restarts += 1

        save_state(state)

    # Catch the alerts the very last step caused before everything shuts down.
    _flush_wait(cfg)
    monitor_and_respond()
    save_state(state)

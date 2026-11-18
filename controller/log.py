"""
controller/log.py — the decision log.  (Owner: R4 · Pseudocode §3.3, Framework §8.1)

One JSON object per line in logs/<run_id>.jsonl, flushed after every line so
`tail -f` shows it live during the demo.  This file is our grading evidence for
"log every agent decision and tool call", so two rules:

  1. Logging must NEVER be the reason a run crashes (write errors -> warning).
  2. The API key never reaches the file (every value is redacted on the way out).

Every line has: time, run_id, agent, event — plus event-specific fields.

Events (Pseudocode §3.3 table):
  run_start, lab_up, lab_down, snort_up, snort_down, llm_call, tool_request,
  tool_result, refusal, approval, alerts, finding, decision, block_truth,
  cleanup, error, run_end
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterable

from controller.clock import now_iso

KNOWN_EVENTS = {
    "run_start", "lab_up", "lab_down", "snort_up", "snort_down", "llm_call",
    "tool_request", "tool_result", "refusal", "approval", "alerts", "finding",
    "decision", "block_truth", "cleanup", "error", "run_end",
}

# Events also echoed as one short line on the terminal (demo terminal 1).
ECHO_EVENTS = {"run_start", "decision", "refusal", "approval", "finding",
               "error", "cleanup", "run_end", "lab_up", "snort_up"}

REDACTED = "[redacted]"


class DecisionLog:
    def __init__(self, path: Path, run_id: str, secrets: Iterable[str] = (), echo: bool = True):
        self.path = Path(path)
        self.run_id = run_id
        self.secrets = [s for s in secrets if s and len(s) >= 8]
        self.echo = echo
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # line-buffered: each write is flushed as soon as the newline lands
        self._fh = open(self.path, "a", encoding="utf-8", buffering=1)

    # ------------------------------------------------------------- redaction
    def _redact(self, value: Any) -> Any:
        if isinstance(value, str):
            for secret in self.secrets:
                if secret in value:
                    value = value.replace(secret, REDACTED)
            return value
        if isinstance(value, dict):
            return {k: self._redact(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._redact(v) for v in value]
        return value

    # ------------------------------------------------------------------ write
    def event(self, event: str, agent: str = "controller", **fields: Any) -> None:
        line = {"time": now_iso(), "run_id": self.run_id, "agent": agent, "event": event}
        if event not in KNOWN_EVENTS:
            line["unknown_event"] = True      # still written; flags a typo
        line.update(fields)
        try:
            text = json.dumps(self._redact(line), default=str, ensure_ascii=False)
            self._fh.write(text + "\n")
            self._fh.flush()
        except Exception as exc:              # rule 1: never crash the run
            print(f"[log] WARNING: could not write {event}: {exc}", file=sys.stderr)
        if self.echo and event in ECHO_EVENTS:
            self._echo(line)

    def _echo(self, line: dict) -> None:
        extras = {k: v for k, v in line.items() if k not in ("time", "run_id", "agent", "event")}
        short = json.dumps(self._redact(extras), default=str, ensure_ascii=False)
        if len(short) > 160:
            short = short[:157] + "..."
        print(f"[{line['time'][11:23]}] {line['agent']:<10} {line['event']:<12} {short}")

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Module-level "current log", so any module can call log_event(...) without
# passing the log object around.  Before open_log() is called (unit tests,
# importing a module on its own), log_event() is a silent no-op.
_current: DecisionLog | None = None


def open_log(run_id: str, logs_dir: str | Path, secrets: Iterable[str] = (), echo: bool = True) -> DecisionLog:
    global _current
    _current = DecisionLog(Path(logs_dir) / f"{run_id}.jsonl", run_id, secrets, echo)
    return _current


def log_event(event: str, agent: str = "controller", **fields: Any) -> None:
    if _current is not None:
        _current.event(event, agent, **fields)


def close_log() -> None:
    global _current
    if _current is not None:
        _current.close()
        _current = None


def current_log_path() -> Path | None:
    return _current.path if _current else None

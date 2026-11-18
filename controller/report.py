"""
controller/report.py — the markdown run report and the committed sample run.
(Owner: R4 · Pseudocode §15, §16.3)
"""

from __future__ import annotations

from typing import Any, Mapping


def write_report(state: dict) -> str:
    """Write logs/<run_id>_report.md and return its path.  (Pseudocode §15)

    header: run id, date, model, flags, git commit, stop reason
    summary table: detection rate, ttd mean/max, ttr mean/max, steps,
                   techniques, tokens, refusals, approvals
    per-technique table: technique | runs | detected | first sid | mean ttd | blocked?
    timeline: step | time | tool + args | reason | outcome | findings | response
    responses: finding | severity | rubric severity | action | reason | applied_at
    sections only if not empty: approvals, refusals, unexplained alerts, missed
        techniques, rubric disagreements, blocked-inference accuracy
    links to logs/<run_id>.jsonl and logs/<run_id>_state.json
    On any error: write what is finished + "(report incomplete)".
    """
    raise NotImplementedError("TODO(R4): write_report — Pseudocode §15")


def save_sample_run(cfg: Mapping[str, Any], state: dict) -> None:
    """Copy this run into logs/sample_run/ (the one logs folder git keeps).  (§16.3)

    empty the folder; copy <run_id>.jsonl, _state.json, _report.md, plus
    <run_dir>/alert_json.txt and step_*.xml; skip files > 1 MB; scan every
    copied file for the API key and redact it; write a README.md saying which
    command produced the run and when.
    """
    raise NotImplementedError("TODO(R4): save_sample_run — Pseudocode §16.3")

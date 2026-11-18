"""
controller/report.py — the markdown run report and the committed sample run.
(Owner: R4 · Pseudocode §15, §16.3)
"""

from __future__ import annotations

import json
import shutil
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from controller.metrics import compute_metrics, read_events, technique_of

SAMPLE_MAX_BYTES = 1_000_000      # files bigger than this are not copied into the sample run
INCOMPLETE = "(report incomplete)"


# ------------------------------------------------------------------ helpers
def _cell(value: Any) -> str:
    """Make any value safe inside one markdown table cell."""
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, separators=(",", ":"), default=str)
    text = str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    return text if len(text) <= 300 else text[:297] + "..."


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return out + [""]


def _num(value: Any, unit: str = "") -> str:
    return "n/a" if value is None else f"{value}{unit}"


def _paths(state: dict) -> tuple[Path, Path, Path]:
    logs = Path(state["run_dir"]).parent
    run_id = state["run_id"]
    return logs / f"{run_id}_report.md", logs / f"{run_id}.jsonl", logs / f"{run_id}_state.json"


# --------------------------------------------------------------- the sections
def _header(state: dict) -> list[str]:
    flags = state.get("flags", {})
    started = read_events(state, "run_start")
    commit = started[0].get("git_commit", "unknown") if started else "unknown"
    return [
        f"# Run report — {state['run_id']}", "",
        f"- **Date:** {state.get('started_at', 'unknown')}",
        f"- **Model:** {flags.get('model', 'unknown')} ({flags.get('provider', 'anthropic')})",
        f"- **Flags:** response_enabled={flags.get('response_enabled')}, "
        f"approval_mode={flags.get('approval_mode')}, dry_run={flags.get('dry_run')}",
        f"- **Git commit:** {commit}",
        f"- **Stop reason:** {state.get('stop') or 'not set'}", "",
    ]


def _summary(state: dict) -> list[str]:
    m, c = state["metrics"], state["metrics"]["cost"]
    rows = [
        ["Detection rate", _num(m["detection_rate"])],
        ["Techniques run / detected", f"{m['techniques_run']} / {m['techniques_detected']}"],
        ["Time to detect (mean / max)", f"{_num(m['ttd_mean_s'], ' s')} / {_num(m['ttd_max_s'], ' s')}"],
        ["Time to respond (mean / max)", f"{_num(m['ttr_mean_s'], ' s')} / {_num(m['ttr_max_s'], ' s')}"],
        ["Attack steps", state["counters"]["steps"]],
        ["Tokens in / out", f"{c['tokens_in']} / {c['tokens_out']}"],
        ["Model calls", c["llm_calls"]],
        ["Refusals", c["refusals"]],
        ["Approvals asked / granted", f"{c['approvals']} / {c['approvals_granted']}"],
    ]
    return ["## Summary", ""] + _table(["Metric", "Value"], rows)


def _per_technique(state: dict) -> list[str]:
    rows = [[t, e["runs"], e["detected"], e["first_sid"], _num(e["mean_ttd_s"], " s"), e["blocked"]]
            for t, e in state["metrics"]["per_technique"].items()]
    return ["## Per technique", ""] + _table(
        ["Technique", "Runs", "Detected", "First SID", "Mean time to detect", "Blocked?"], rows)


def _timeline(state: dict) -> list[str]:
    by_step: dict[Any, list[dict]] = {}
    for f in state.get("findings", []):
        by_step.setdefault(f.get("linked_attack_step"), []).append(f)
    responses_for: dict[Any, list[dict]] = {}
    for r in state.get("responses", []):
        responses_for.setdefault(r.get("finding_id"), []).append(r)
    rows = []
    for s in state["attack"]["steps"]:
        found = by_step.get(s.get("step"), [])
        acts = [f"{r.get('id')} {r.get('action')}" for f in found for r in responses_for.get(f.get("id"), [])]
        rows.append([s.get("step"), s.get("started_at"),
                     f"{s.get('tool')} {json.dumps(s.get('args'), separators=(',', ':'), default=str)}",
                     s.get("reason"), s.get("outcome"),
                     ", ".join(f.get("id", "?") for f in found), ", ".join(acts)])
    return ["## Timeline", ""] + _table(
        ["Step", "Time", "Tool + args", "Reason", "Outcome", "Findings", "Response"], rows)


def _responses(state: dict) -> list[str]:
    rows = [[r.get("finding_id"), r.get("severity"), r.get("rubric_severity"), r.get("action"),
             r.get("reason"), r.get("applied_at")] for r in state.get("responses", [])]
    return ["## Responses", ""] + _table(
        ["Finding", "Severity", "Rubric severity", "Action", "Reason", "Applied at"], rows)


def _optional_sections(state: dict) -> list[str]:
    """Each block appears only when it has something to say."""
    out: list[str] = []
    m = state["metrics"]

    if state.get("approvals"):
        out += ["## Approvals", ""] + _table(
            ["Agent", "Action", "Approved", "By", "Time"],
            [[a.get("agent"), a.get("action"), a.get("approved"), a.get("by"), a.get("time")]
             for a in state["approvals"]])

    refusals = read_events(state, "refusal")
    if refusals:
        out += [f"## Refusals ({len(refusals)})", ""] + _table(
            ["Agent", "Tool", "Reason"],
            [[r.get("agent"), r.get("tool"), r.get("reason")] for r in refusals])

    unexplained = [f for f in state.get("findings", []) if f.get("linked_attack_step") is None]
    if unexplained:
        out += ["## Unexplained alerts (no attack step linked)", ""] + _table(
            ["Finding", "Source", "Destination", "SIDs", "Message"],
            [[f.get("id"), f.get("src"), f.get("dst"), f.get("snort_sids"), f.get("msg")]
             for f in unexplained])

    if m["missed"]:
        out += ["## Missed techniques", "", ", ".join(m["missed"]), ""]

    disagreements = [r for r in state.get("responses", [])
                     if r.get("rubric_severity") and r.get("severity") != r.get("rubric_severity")]
    if disagreements:
        out += ["## Rubric disagreements (agent vs. rubric)", ""] + _table(
            ["Finding", "Agent severity", "Rubric severity", "Reason"],
            [[r.get("finding_id"), r.get("severity"), r.get("rubric_severity"), r.get("reason")]
             for r in disagreements])

    inf = m["inference"]
    if any(inf.values()):
        out += ["## Blocked-inference accuracy", ""] + _table(
            ["Correctly inferred blocked", "Wrongly inferred blocked", "Missed an active block"],
            [[inf["true_blocked"], inf["false_blocked"], inf["missed_block"]]])

    adapt = m["adaptation"]
    out += ["## Adaptation", ""] + _table(
        ["Blocked steps", "Switched to a quieter technique", "Steps without a reason"],
        [[adapt["blocked_steps"], adapt["switched_to_quiet"], adapt["steps_without_reason"]]])
    return out


# ----------------------------------------------------------------- write_report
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
    report_file, log_file, state_file = _paths(state)
    lines: list[str] = []
    failed = False

    def section(builder: Callable[[dict], list[str]]) -> None:
        nonlocal failed
        try:
            lines.extend(builder(state))
        except Exception as exc:               # keep what is finished, note what is not
            failed = True
            lines.extend([f"_(section {builder.__name__.strip('_')} failed: {exc})_", ""])
            traceback.print_exc(limit=2)

    section(_header)
    try:
        if not state.get("metrics"):
            compute_metrics(state)
    except Exception as exc:
        failed = True
        lines.extend([f"_(metrics failed: {exc})_", ""])
    if state.get("metrics"):
        for builder in (_summary, _per_technique, _timeline, _responses, _optional_sections):
            section(builder)
    lines += ["## Files", "", f"- Decision log: `{log_file.name}`", f"- Final state: `{state_file.name}`", ""]
    if failed:
        lines += [INCOMPLETE, ""]

    report_file.write_text("\n".join(lines), encoding="utf-8")
    return str(report_file)


# --------------------------------------------------------------- save_sample_run
def save_sample_run(cfg: Mapping[str, Any], state: dict) -> None:
    """Copy this run into logs/sample_run/ (the one logs folder git keeps).  (§16.3)

    empty the folder; copy <run_id>.jsonl, _state.json, _report.md, plus
    <run_dir>/alert_json.txt and step_*.xml; skip files > 1 MB; scan every
    copied file for the API key and redact it; write a README.md saying which
    command produced the run and when.

    Safety: the only folder this ever empties is <logs_dir>/sample_run.
    """
    logs_dir = Path(cfg["paths"]["logs_dir"]).resolve()
    sample = Path(cfg["paths"]["sample_run_dir"]).resolve()
    if sample.name != "sample_run" or sample.parent != logs_dir:
        raise ValueError(f"refusing to empty {sample}: not <logs>/sample_run")
    if sample.exists():
        shutil.rmtree(sample)
    sample.mkdir(parents=True)

    run_id, run_dir = state["run_id"], Path(state["run_dir"])
    candidates = [logs_dir / f"{run_id}.jsonl", logs_dir / f"{run_id}_state.json",
                  logs_dir / f"{run_id}_report.md", logs_dir / f"{run_id}_report.html",
                  run_dir / cfg["snort"]["alert_file_name"]] + sorted(run_dir.glob("step_*.xml"))

    from config.loader import all_secrets
    secrets = [s for s in all_secrets(cfg) if len(s) >= 8]
    copied: list[str] = []
    skipped: list[str] = []
    for src in candidates:
        if not src.is_file():
            continue
        if src.stat().st_size > SAMPLE_MAX_BYTES:
            skipped.append(f"{src.name} (over 1 MB)")
            continue
        text = src.read_text(encoding="utf-8", errors="replace")
        for secret in secrets:
            text = text.replace(secret, "[redacted]")
        (sample / src.name).write_text(text, encoding="utf-8")
        copied.append(src.name)

    flags = cfg["flags"]
    command = f"sudo .venv/bin/python -m controller --model {flags['model_choice']}"
    if flags.get("provider", "anthropic") != "anthropic":
        command += f" --provider {flags['provider']}"
    if not flags["response_enabled"]:
        command += " --no-response"
    if flags["approval_mode"] != "ask":
        command += f" --approval {flags['approval_mode']}"
    if cfg["monitoring"]["label_with_llm"]:
        command += " --label"
    readme = [
        f"# Sample run {run_id}", "",
        f"Produced on {datetime.now().isoformat(timespec='seconds')} with:", "",
        f"    {command}", "",
        f"Stop reason: {state.get('stop')}", "", "Files:", "",
    ] + [f"- {name}" for name in copied]
    if skipped:
        readme += ["", "Not copied: " + ", ".join(skipped)]
    (sample / "README.md").write_text("\n".join(readme) + "\n", encoding="utf-8")

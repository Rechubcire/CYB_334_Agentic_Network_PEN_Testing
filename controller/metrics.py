"""
controller/metrics.py — numbers for the results slide.  (Owner: R4 · Pseudocode §14)

Computed only from the saved state (plus the block_truth lines of the decision
log that sits next to it) at the end of a run, so it can be re-run on an old
run:

    from controller.state import load_state
    from controller.metrics import compute_metrics
    compute_metrics(load_state("logs/<run_id>_state.json"))

What goes on the results slide: detection rate, mean time to detect, mean time
to respond, per-technique detected/missed table, and the adaptation numbers
from a run with the Response Agent on vs --no-response.
"""

from __future__ import annotations

import json
from pathlib import Path
from statistics import mean
from typing import Any, Optional

from config.settings import QUIET_TECHNIQUES
from controller.clock import parse_iso, seconds_between

NO_REASON = "(no reason given)"


# ------------------------------------------------------------------ helpers
def log_path(state: dict) -> Path:
    """logs/<run_id>.jsonl — it sits next to logs/<run_id>/ (the run_dir)."""
    return Path(state["run_dir"]).parent / f"{state['run_id']}.jsonl"


def read_events(state: dict, event: str) -> list[dict]:
    """Every line of this run's decision log whose event is `event`.
    A missing file or a damaged line is skipped, never an error."""
    path = log_path(state)
    found: list[dict] = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict) and row.get("event") == event:
                    found.append(row)
    except OSError:
        pass
    return found


def technique_of(step: dict) -> str:
    """The name a step is counted under: scan_type for nmap, scapy_<probe> for Scapy."""
    args = step.get("args") or {}
    tool = step.get("tool")
    if tool == "nmap_scan":
        return args.get("scan_type") or "nmap_scan"
    if tool == "scapy_probe":
        return f"scapy_{args.get('probe_type') or 'probe'}"
    return tool or "unknown"


def is_quiet(step: dict) -> bool:
    """Counted as a 'quieter' technique when adapting (settings.QUIET_TECHNIQUES
    lists scan-type names and the tool name scapy_probe)."""
    return technique_of(step) in QUIET_TECHNIQUES or step.get("tool") in QUIET_TECHNIQUES


def _seconds(earlier: Optional[str], later: Optional[str]) -> Optional[float]:
    """Seconds between two ISO times, never negative (Snort's clock and ours can
    disagree by a few ms), or None if either time is missing/unreadable."""
    if not earlier or not later:
        return None
    try:
        return max(0.0, seconds_between(earlier, later))
    except (ValueError, TypeError):
        return None


def _stats(values: list[float]) -> tuple[Optional[float], Optional[float]]:
    """(mean, max) rounded to ms, or (None, None) for an empty list."""
    if not values:
        return None, None
    return round(mean(values), 3), round(max(values), 3)


def _first_seen_key(finding: dict) -> Any:
    try:
        return parse_iso(finding["first_seen"])
    except (KeyError, ValueError, TypeError):
        return parse_iso("9999-12-31T00:00:00+00:00")


# ----------------------------------------------------------------- the metrics
def compute_metrics(state: dict) -> dict:
    """Fill state["metrics"] and return it.

    steps        = attack steps whose outcome is not "error"
    techniques   = distinct scan_type (or probe_type) among those steps
    detected     = techniques with >= 1 finding linked to one of their steps
    detection_rate = |detected| / |techniques|
    ttd          = earliest linked finding.first_seen - step.started_at, per detected step
    ttr          = response.applied_at - its finding.first_seen, per applied response
    per_technique: runs, detected?, first sid, mean ttd, ever blocked?
    missed, unexplained (findings with linked_attack_step None)
    adaptation   : blocked steps, switched_to_quiet (blocked step followed by a
                   QUIET_TECHNIQUES step), steps_without_reason
    inference    : true_blocked / false_blocked / missed_block — from the
                   block_truth lines in the decision log
    cost         : tokens in/out, llm calls, refusals, approvals
    Use controller.clock.seconds_between for every time difference.
    """
    all_steps = sorted(state["attack"]["steps"], key=lambda s: s.get("step") or 0)
    steps = [s for s in all_steps if s.get("outcome") != "error"]
    findings = state.get("findings", [])
    responses = state.get("responses", [])

    linked: dict[Any, list[dict]] = {}
    for f in findings:
        if f.get("linked_attack_step") is not None:
            linked.setdefault(f["linked_attack_step"], []).append(f)

    # --- per step: was it detected, and how fast?
    ttd_all: list[float] = []
    per: dict[str, dict[str, Any]] = {}
    for step in steps:
        tech = technique_of(step)
        entry = per.setdefault(tech, {"runs": 0, "detected": False, "first_sid": None,
                                      "ttd": [], "blocked": False})
        entry["runs"] += 1
        if step.get("outcome") == "blocked":
            entry["blocked"] = True
        hits = sorted(linked.get(step.get("step"), []), key=_first_seen_key)
        if not hits:
            continue
        entry["detected"] = True
        if entry["first_sid"] is None and hits[0].get("snort_sids"):
            entry["first_sid"] = hits[0]["snort_sids"][0]
        ttd = _seconds(step.get("started_at"), hits[0].get("first_seen"))
        if ttd is not None:
            entry["ttd"].append(ttd)
            ttd_all.append(ttd)

    detected = [t for t, e in per.items() if e["detected"]]
    missed = [t for t, e in per.items() if not e["detected"]]

    # --- time to respond
    by_id = {f.get("id"): f for f in findings}
    ttr_all: list[float] = []
    for r in responses:
        finding = by_id.get(r.get("finding_id"))
        if r.get("applied_at") and finding:
            ttr = _seconds(finding.get("first_seen"), r["applied_at"])
            if ttr is not None:
                ttr_all.append(ttr)

    ttd_mean, ttd_max = _stats(ttd_all)
    ttr_mean, ttr_max = _stats(ttr_all)

    per_technique = {}
    for tech, e in per.items():
        per_technique[tech] = {
            "runs": e["runs"], "detected": e["detected"], "first_sid": e["first_sid"],
            "mean_ttd_s": _stats(e["ttd"])[0], "blocked": e["blocked"],
        }

    # --- adaptation evidence (uses ALL steps, in order, so a failed step in
    #     between still counts as "the next step")
    blocked_steps = [i for i, s in enumerate(all_steps) if s.get("outcome") == "blocked"]
    switched = sum(1 for i in blocked_steps
                   if i + 1 < len(all_steps) and is_quiet(all_steps[i + 1]))
    adaptation = {
        "blocked_steps": len(blocked_steps),
        "switched_to_quiet": switched,
        "steps_without_reason": sum(1 for s in all_steps
                                    if not (s.get("reason") or "").strip() or s.get("reason") == NO_REASON),
    }

    # --- was the agent's "blocked" inference right? (ground truth = block_truth log lines)
    inference = {"true_blocked": 0, "false_blocked": 0, "missed_block": 0}
    for row in read_events(state, "block_truth"):
        inferred, active = row.get("inferred"), bool(row.get("block_active"))
        if inferred == "blocked" and active:
            inference["true_blocked"] += 1
        elif inferred == "blocked" and not active:
            inference["false_blocked"] += 1
        elif inferred == "ok" and active:
            inference["missed_block"] += 1

    counters = state.get("counters", {})
    approvals = state.get("approvals", [])
    cost = {
        "tokens_in": counters.get("tokens_in", 0), "tokens_out": counters.get("tokens_out", 0),
        "llm_calls": counters.get("llm_calls", 0), "tool_calls": counters.get("tool_calls", 0),
        "refusals": counters.get("refusals", 0),
        "approvals": len(approvals),
        "approvals_granted": sum(1 for a in approvals if a.get("approved")),
    }

    state["metrics"] = {
        "techniques_run": len(per),
        "techniques_detected": len(detected),
        "detection_rate": round(len(detected) / len(per), 3) if per else None,
        "time_to_detect_s": [round(v, 3) for v in ttd_all],
        "time_to_respond_s": [round(v, 3) for v in ttr_all],
        "ttd_mean_s": ttd_mean, "ttd_max_s": ttd_max,
        "ttr_mean_s": ttr_mean, "ttr_max_s": ttr_max,
        "per_technique": per_technique,
        "missed": missed,
        "unexplained": sum(1 for f in findings if f.get("linked_attack_step") is None),
        "adaptation": adaptation,
        "inference": inference,
        "cost": cost,
    }
    return state["metrics"]

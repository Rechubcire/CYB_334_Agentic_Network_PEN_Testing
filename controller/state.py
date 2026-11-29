"""
controller/state.py — the shared state: one JSON object per run.  (Owner: R4 · Pseudocode §3.2)

The state is the ONLY way agents talk to each other.  Agents never write to it
directly: they return results, and the controller records them.  It is saved
to logs/<run_id>_state.json after every cycle with an atomic rename, so a crash
never leaves a half-written file.

Schema: Framework doc §3 (copied in docs/state_schema.md).  Raw tool output
(nmap XML, raw alert JSON) lives in logs/<run_id>/, NOT in the state, so the
state stays small enough to summarize into a prompt.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping

from controller.clock import make_run_id, now_iso


def new_state(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Create the run's state and its raw-output folder logs/<run_id>/."""
    logs_dir = Path(cfg["paths"]["logs_dir"])
    logs_dir.mkdir(parents=True, exist_ok=True)

    # Two runs started in the same second get -2, -3 ... instead of colliding.
    base = make_run_id()
    run_id, n = base, 1
    while (logs_dir / run_id).exists():
        n += 1
        run_id = f"{base}-{n}"
    run_dir = logs_dir / run_id
    run_dir.mkdir(parents=True)

    flags = cfg["flags"]
    return {
        "run_id": run_id,
        "started_at": now_iso(),
        "run_dir": str(run_dir),
        "scope": {
            "allowed_cidr": cfg["lab"]["cidr"],
            "attacker": cfg["lab"]["attacker"],
            "targets": list(cfg["lab"]["targets"]),
        },
        "limits": dict(cfg["limits"]),
        "attack": {"steps": [], "known_hosts": [],
                   "no_tool_turns": 0},   # tool-less attack turns in a row (3 ends the run)
        "findings": [],
        "responses": [],
        "approvals": [],
        "metrics": {},
        "active_blocks": {},   # src_ip -> {applied_at, reason, finding_ids}
        "counters": {
            "steps": 0, "tool_calls": 0, "refusals": 0,
            "llm_calls": 0, "tokens_in": 0, "tokens_out": 0,
        },
        "flags": {
            "response_enabled": flags["response_enabled"],
            "provider": flags.get("provider", "anthropic"),
            "model": flags["model"],
            "approval_mode": flags["approval_mode"],
            "dry_run": flags["dry_run"],
        },
        "warnings": [],        # one-shot notes for the next summary_for(attack)
        "stop": None,          # set to a reason string to end the run cleanly
    }


def state_path(state: Mapping[str, Any]) -> Path:
    return Path(state["run_dir"]).parent / f"{state['run_id']}_state.json"


def save_state(state: Mapping[str, Any]) -> Path:
    """Write the state atomically: write a .tmp file, then rename over the real one."""
    final = state_path(state)
    tmp = final.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, default=str)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, final)     # atomic on the same filesystem
    return final


def load_state(path: str | Path) -> dict[str, Any]:
    """Read a saved state back (for metrics/report work on an old run)."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def next_id(prefix: str, items: list) -> str:
    """F-001, F-002 ... / R-001 ... — based on how many items already exist."""
    return f"{prefix}-{len(items) + 1:03d}"


# ------------------------------------------------------------------ summaries
SUMMARY_MAX_CHARS = 4000
SHORT_RESULT_CHARS = 200
LAST_STEPS_FOR_ATTACK = 3
LAST_RESPONSES_FOR_RESPONSE = 5


def _short(value: Any, limit: int = SHORT_RESULT_CHARS) -> str:
    """A compact one-line view of any value, cut to `limit` characters."""
    text = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"), default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _compact(summary: Mapping[str, Any]) -> str:
    return json.dumps(summary, separators=(",", ":"), default=str, ensure_ascii=False)


def _findings_view(findings: list, with_label: bool) -> list[dict]:
    """The finding fields an agent needs (no timestamps beyond first_seen)."""
    keep = ["id", "src", "dst", "snort_sids", "snort_gids", "msg", "alert_count",
            "first_seen", "linked_attack_step"]
    if with_label:
        keep.append("label")
    return [{k: f.get(k) for k in keep if k in f} for f in findings]


def _unanswered(state: Mapping[str, Any]) -> list[dict]:
    """Findings that have no response yet: 'new' from the Response Agent's view."""
    answered = {r.get("finding_id") for r in state.get("responses", [])}
    return [f for f in state.get("findings", []) if f.get("id") not in answered]


def summary_for(agent: str, state: Mapping[str, Any]) -> str:
    """What each agent sees each turn — small on purpose so token use stays flat.

    Pseudocode §3.2:
      attack     -> scope targets, known_hosts, last 3 steps (tool, args,
                    outcome, short result), steps_left, warnings
      monitoring -> the new findings without labels
      response   -> new findings, active_blocks, last 5 responses,
                    scope.attacker, scope.targets
    Return compact JSON; while it is longer than SUMMARY_MAX_CHARS, drop the
    oldest step / response.  Never include raw tool output or the API key.

    Read-only: this never changes the state.  (The one-shot `warnings` are
    cleared by agent_loop.run_agent_turn after they have been shown.)

    Two choices the pseudocode leaves open:
      * "new findings" for the response agent = findings with no response yet.
      * "new findings without labels" for the monitoring agent = findings whose
        label is still empty.
    `trim` below lists, per agent, what is dropped first when the text is too long.
    """
    scope = state["scope"]
    counters = state["counters"]
    limits = state["limits"]

    if agent == "attack":
        steps = state["attack"]["steps"][-LAST_STEPS_FOR_ATTACK:]
        summary: dict[str, Any] = {
            "lab_subnet": scope["allowed_cidr"],
            "targets": list(scope["targets"]),
            "known_hosts": list(state["attack"]["known_hosts"]),
            "last_steps": [
                {"step": s.get("step"), "tool": s.get("tool"), "args": s.get("args"),
                 "outcome": s.get("outcome"), "result": _short(s.get("result_summary"))}
                for s in steps
            ],
            "steps_left": max(0, limits["max_steps"] - counters["steps"]),
            "warnings": list(state.get("warnings", [])),
        }
        trim = ["last_steps", "known_hosts"]

    elif agent == "monitoring":
        unlabeled = [f for f in state.get("findings", []) if not f.get("label")]
        summary = {"findings": _findings_view(unlabeled, with_label=False)}
        trim = ["findings"]

    elif agent == "response":
        responses = state.get("responses", [])[-LAST_RESPONSES_FOR_RESPONSE:]
        summary = {
            "attacker": scope["attacker"],
            "targets": list(scope["targets"]),
            "new_findings": _findings_view(_unanswered(state), with_label=True),
            "active_blocks": dict(state.get("active_blocks", {})),
            "last_responses": [
                {"id": r.get("id"), "finding_id": r.get("finding_id"),
                 "severity": r.get("severity"), "action": r.get("action"),
                 "reason": _short(r.get("reason"))}
                for r in responses
            ],
        }
        trim = ["last_responses", "new_findings"]

    else:
        raise ValueError(f"summary_for: unknown agent {agent!r}")

    text = _compact(summary)
    while len(text) > SUMMARY_MAX_CHARS:
        # drop the OLDEST entry (front of the list) of the first list that still has any
        for key in trim:
            if summary.get(key):
                summary[key] = summary[key][1:]
                break
        else:
            break              # nothing left to drop; return what we have
        text = _compact(summary)
    return text

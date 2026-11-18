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
        "attack": {"steps": [], "known_hosts": []},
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


# ------------------------------------------------------------------- TODO (R4)
SUMMARY_MAX_CHARS = 4000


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
    """
    raise NotImplementedError("TODO(R4): summary_for — Pseudocode §3.2")

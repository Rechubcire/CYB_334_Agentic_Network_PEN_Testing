"""
agents/monitoring/findings.py — alerts -> findings, each linked to the attack
step that caused it.  (Owner: R1 · Pseudocode §11)

Mostly plain code. Linking a finding to its step is what gives us the two key
numbers: detection rate and time to detect.

Finding (appended to state["findings"]):
    {"id": "F-001", "src", "dst", "snort_sids": [sid], "msg",
     "first_seen", "last_seen", "alert_count", "label": None,
     "linked_attack_step": int | None}
"""

from __future__ import annotations

from typing import Any, Mapping

# (src, dst, sid) -> finding still collecting alerts.  Module-level so it
# survives between ticks; call reset_groups() at the start of each run/test.
OPEN_GROUPS: dict[tuple, dict] = {}


def reset_groups() -> None:
    OPEN_GROUPS.clear()


# ------------------------------------------------------------------- TODO (R1)
def build_findings(cfg: Mapping[str, Any], alerts: list[dict], state: dict) -> list[dict]:
    """Group alerts into findings; return ONLY brand-new findings.  (§11)

    for each alert, oldest first:
        key = (src, dst, sid); g = OPEN_GROUPS.get(key)
        g exists and alert.time - g.last_seen <= findings.group_window_s:
            g.alert_count += 1; g.last_seen = alert.time
        else:
            g = new finding with next_id("F", state["findings"]), linked_attack_step =
                link_to_step(cfg, g, state); OPEN_GROUPS[key] = g
            append to state["findings"] and to the returned list; log_event("finding", ...)
    """
    raise NotImplementedError("TODO(R1): build_findings — Pseudocode §11")


def link_to_step(cfg: Mapping[str, Any], finding: Mapping, state: Mapping) -> int | None:
    """Step number of the latest attack step that could have caused this finding, or None.

    candidates: (step.args.target == finding.dst OR step is a ping_sweep whose subnet
    contains finding.dst) AND step.started_at <= finding.first_seen
    AND finding.first_seen <= (step.ended_at or now) + findings.link_slack_s
    """
    raise NotImplementedError("TODO(R1): link_to_step — Pseudocode §11")

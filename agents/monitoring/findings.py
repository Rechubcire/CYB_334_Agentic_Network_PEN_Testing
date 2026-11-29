"""
agents/monitoring/findings.py — alerts -> findings, each linked to the attack
step that caused it.  (Owner: R1 · Pseudocode §11)

Mostly plain code. Linking a finding to its step is what gives us the two key
numbers: detection rate and time to detect.

Finding (appended to state["findings"]):
    {"id": "F-001", "src", "dst", "snort_sids": [sid], "snort_gids": [gid], "msg",
     "first_seen", "last_seen", "alert_count", "label": None,
     "linked_attack_step": int | None}
"""

from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any, Mapping

from controller.clock import now_iso, parse_iso
from controller.log import log_event
from controller.state import next_id

# (src, dst, gid, sid) -> finding still collecting alerts.  Module-level so it
# survives between ticks; call reset_groups() at the start of each run/test.
OPEN_GROUPS: dict[tuple, dict] = {}


def reset_groups() -> None:
    OPEN_GROUPS.clear()


def _ts(iso: str) -> float:
    return parse_iso(iso).timestamp()


def build_findings(cfg: Mapping[str, Any], alerts: list[dict], state: dict) -> list[dict]:
    """Group alerts into findings; return ONLY brand-new findings.  (§11)

    for each alert, oldest first:
        key = (src, dst, gid, sid); g = OPEN_GROUPS.get(key)
        g exists, alert.time - g.last_seen <= findings.group_window_s AND the alert
        links to the same attack step as g:
            g.alert_count += 1; g.last_seen = alert.time
        else:
            g = new finding with next_id("F", state["findings"]), linked_attack_step =
                link_to_step(cfg, g, state); OPEN_GROUPS[key] = g
            append to state["findings"] and to the returned list; log_event("finding", ...)

    A group that keeps getting alerts stays ONE finding even across ticks, so a
    long scan is one finding with a big alert_count, not hundreds of findings.
    Two back-to-back scans of the same host stay SEPARATE findings: an alert only
    extends a group that is linked to the same attack step.
    """
    window = cfg["findings"]["group_window_s"]
    if not state["findings"]:
        reset_groups()      # a fresh run (or test) must never extend an old run's groups
    new: list[dict] = []
    for alert in sorted(alerts, key=lambda a: a["time"]):
        # sids are only unique within a gid (116:1 is not 122:1), so gid is part of the key
        key = (alert["src"], alert["dst"], alert["gid"], alert["sid"])
        group = OPEN_GROUPS.get(key)
        # Which step could have caused this alert?  Reuse link_to_step with a stand-in
        # finding made from the alert, so grouping and linking use one definition.
        alert_step = link_to_step(
            cfg, {"dst": alert["dst"], "first_seen": alert["time"]}, state)
        if (group is not None and _ts(alert["time"]) - _ts(group["last_seen"]) <= window
                and alert_step == group["linked_attack_step"]):
            group["alert_count"] += 1
            # Snort can write lines slightly out of order; last_seen only moves forward
            if _ts(alert["time"]) > _ts(group["last_seen"]):
                group["last_seen"] = alert["time"]
            continue
        group = {
            "id": next_id("F", state["findings"]),
            "src": alert["src"],
            "dst": alert["dst"],
            "snort_sids": [alert["sid"]],
            "snort_gids": [alert["gid"]],     # lets the rubric recognise gid 122 (port_scan)
            "msg": alert["msg"],
            "first_seen": alert["time"],
            "last_seen": alert["time"],
            "alert_count": 1,
            "label": None,
            "linked_attack_step": None,
        }
        group["linked_attack_step"] = alert_step
        OPEN_GROUPS[key] = group
        state["findings"].append(group)
        new.append(group)
        log_event("finding", "monitoring", id=group["id"], src=group["src"], dst=group["dst"],
                  sid=alert["sid"], msg=group["msg"], first_seen=group["first_seen"],
                  linked_attack_step=group["linked_attack_step"])
    return new


def _covers(step: Mapping, dst: str) -> bool:
    """Could this step have sent traffic to dst?  Same target, or a ping_sweep of a
    subnet that contains dst."""
    target = (step.get("args") or {}).get("target")
    if not isinstance(target, str) or not isinstance(dst, str):
        return False
    if target == dst:
        return True
    if (step.get("args") or {}).get("scan_type") == "ping_sweep" and "/" in target:
        try:
            return ip_address(dst) in ip_network(target, strict=False)
        except ValueError:
            return False
    return False


def link_to_step(cfg: Mapping[str, Any], finding: Mapping, state: Mapping) -> int | None:
    """Step number of the latest attack step that could have caused this finding, or None.

    candidates: (step.args.target == finding.dst OR step is a ping_sweep whose subnet
    contains finding.dst) AND step.started_at <= finding.first_seen
    AND finding.first_seen <= (step.ended_at or now) + findings.link_slack_s
    """
    slack = cfg["findings"]["link_slack_s"]
    seen = _ts(finding["first_seen"])
    best: int | None = None
    for step in state["attack"]["steps"]:
        if not step.get("started_at") or not _covers(step, finding.get("dst")):
            continue
        end = _ts(step["ended_at"]) if step.get("ended_at") else _ts(now_iso())
        if _ts(step["started_at"]) <= seen <= end + slack:
            if best is None or step["step"] > best:
                best = step["step"]
    return best

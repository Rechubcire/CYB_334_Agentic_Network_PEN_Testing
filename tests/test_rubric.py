"""
tests/test_rubric.py — the code copy of the severity rubric (Pseudocode §12.1).

These tests are the spec for agents/response/rubric.py. Each one builds a small
state by hand, so no lab, Snort or model is needed.
"""

from __future__ import annotations

import types
from datetime import datetime, timedelta, timezone

from agents.response.rubric import (
    DEFAULT_SCAN_GIDS,
    DEFAULT_WINDOW_S,
    SEVERITIES,
    rubric_severity,
)
from config.loader import load_config
from config.settings import SETTINGS
from tests.helpers import scope_state

BASE = datetime(2026, 11, 30, 18, 20, 5, tzinfo=timezone.utc)


def at(seconds: float) -> str:
    """An ISO UTC time this many seconds after BASE, in the same format as now_iso()."""
    return (BASE + timedelta(seconds=seconds)).isoformat(timespec="milliseconds")


def finding(fid, src, dst, t=0.0, sids=(1,), **extra):
    """A finding shaped like agents/monitoring/findings.py, timed at t seconds."""
    record = {
        "id": fid, "src": src, "dst": dst, "snort_sids": list(sids), "msg": "test",
        "first_seen": at(t), "last_seen": at(t), "alert_count": 1, "label": None,
        "linked_attack_step": None,
    }
    record.update(extra)
    return record


def step(number, scan_type=None, tool="nmap_scan"):
    """An attack step shaped like state["attack"]["steps"] entries."""
    args = {"target": "10.0.0.2"}
    if scan_type is not None:
        args["scan_type"] = scan_type
    return {"step": number, "tool": tool, "args": args, "reason": "test",
            "started_at": at(0), "ended_at": at(1), "result_summary": "", "outcome": "ok"}


def state_with(findings=(), steps=()):
    """Base state from tests/helpers.scope_state() plus the two lists the rubric reads."""
    state = scope_state()
    state["findings"] = list(findings)
    state["attack"] = {"steps": list(steps), "known_hosts": []}
    return state


# ------------------------------------------------------------------- low
def test_low_for_icmp_single_host():
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1000001,))
    assert rubric_severity(f, state_with([f])) == "low"


def test_low_when_source_hits_same_host_twice():
    # Two alerts to the SAME destination are one host, not two: still low.
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1000001,))
    f2 = finding("F-002", "10.0.0.1", "10.0.0.2", t=5, sids=(1000002,))
    assert rubric_severity(f1, state_with([f1, f2])) == "low"


def test_low_when_other_source_hits_a_second_host():
    # A different source does not count toward this source's hosts_hit.
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1000001,))
    f2 = finding("F-002", "10.0.0.2", "10.0.0.3", t=5, sids=(1000001,))
    assert rubric_severity(f1, state_with([f1, f2])) == "low"


# ---------------------------------------------------------------- medium
def test_medium_via_scan_sid_from_cfg():
    cfg = {"response": {"scan_gids": [], "scan_sids": [1000005], "rubric_window_s": 60}}
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1000005,))
    assert rubric_severity(f, state_with([f]), cfg) == "medium"


def test_scan_sid_is_low_when_cfg_does_not_list_it():
    # The same finding is low when cfg does not list its sid: cfg really is used.
    cfg = {"response": {"scan_gids": [], "scan_sids": [999], "rubric_window_s": 60}}
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1000005,))
    assert rubric_severity(f, state_with([f]), cfg) == "low"


def test_medium_via_gid_122_field():
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), gid=122)
    assert rubric_severity(f, state_with([f])) == "medium"


def test_medium_via_snort_gids_list():
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), snort_gids=[122])
    assert rubric_severity(f, state_with([f])) == "medium"


def test_other_gid_is_not_a_scan():
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1000001,), gid=1)
    assert rubric_severity(f, state_with([f])) == "low"


# ------------------------------------------------------------------ high
def test_high_two_distinct_hosts_within_window():
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=30, sids=(1,), gid=122)
    state = state_with([f1, f2])
    assert rubric_severity(f1, state) == "high"
    assert rubric_severity(f2, state) == "high"


def test_high_at_exactly_the_window_edge():
    # 60 s apart is still "within the last 60 s" (<= window).
    # gid 122: only port-scan findings count toward the two-host rule.
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=60, sids=(1,), gid=122)
    assert rubric_severity(f1, state_with([f1, f2])) == "high"


def test_not_high_when_second_host_is_outside_window():
    # 61 s apart: only one host in the window, so this is medium (gid 122), not high.
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=61, sids=(1,), gid=122)
    assert rubric_severity(f1, state_with([f1, f2])) == "medium"


def test_window_comes_from_cfg():
    # With a 10 s window, a second host 30 s later no longer counts.
    cfg = {"response": {"scan_gids": [122], "scan_sids": [], "rubric_window_s": 10}}
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=30, sids=(1,), gid=122)
    assert rubric_severity(f1, state_with([f1, f2]), cfg) == "medium"


def test_window_counts_findings_that_came_before():
    # The window is symmetric: an earlier finding to a second host also counts.
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=30, sids=(1,), gid=122)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=0, sids=(1,), gid=122)
    assert rubric_severity(f1, state_with([f2, f1])) == "high"


# ------------------------------------- two-host rule counts port scans only
def real_cfg():
    """The real loaded config (real scan_sids), ignoring any .env on this machine."""
    return load_config(types.SimpleNamespace(dry_run=True), env_file="/nonexistent/no-such.env")


def test_ping_sweep_to_two_hosts_stays_low():
    # The first VM run: the opening sweep reached h2 and h3 within a second, was
    # rated high, and the attacker was blocked before scanning any port.
    cfg = real_cfg()
    steps = [step(1, "ping_sweep")]
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1000002,), linked_attack_step=1)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=0.5, sids=(1000002,), linked_attack_step=1)
    state = state_with([f1, f2], steps)
    assert rubric_severity(f1, state, cfg) == "low"
    assert rubric_severity(f2, state, cfg) == "low"


def test_scan_alerts_caused_by_ping_sweep_do_not_count():
    # A port_scan sweep alert (gid 122) caused by the ping_sweep step is a scan
    # finding (medium), but host discovery never makes it high.
    steps = [step(1, "ping_sweep")]
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122, linked_attack_step=1)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=1, sids=(1,), gid=122, linked_attack_step=1)
    state = state_with([f1, f2], steps)
    assert rubric_severity(f1, state) == "medium"


def test_icmp_to_second_host_does_not_lift_a_port_scan():
    # One port scan of h2 plus ICMP to h3: only one host was port-scanned -> medium.
    cfg = real_cfg()
    steps = [step(1, "ping_sweep"), step(2, "syn_top_ports")]
    sweep = finding("F-001", "10.0.0.1", "10.0.0.3", t=0, sids=(1000002,), linked_attack_step=1)
    scan = finding("F-002", "10.0.0.1", "10.0.0.2", t=10, sids=(1000010,), linked_attack_step=2)
    assert rubric_severity(scan, state_with([sweep, scan], steps), cfg) == "medium"


def test_port_scans_of_two_hosts_with_real_scan_sids_are_high():
    # The intended block: syn_top_ports on h2, then on h3, within 60 s.
    cfg = real_cfg()
    steps = [step(1, "ping_sweep"), step(2, "syn_top_ports"), step(3, "syn_top_ports")]
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=5, sids=(1000010,), linked_attack_step=2)
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=20, sids=(1000010,), linked_attack_step=3)
    state = state_with([f1, f2], steps)
    assert rubric_severity(f1, state, cfg) == "high"
    assert rubric_severity(f2, state, cfg) == "high"


def test_high_os_detect_after_earlier_step():
    steps = [step(1, "ping_sweep"), step(2, "os_detect")]
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), linked_attack_step=2)
    assert rubric_severity(f, state_with([f], steps)) == "high"


def test_high_service_version_after_earlier_step():
    steps = [step(1, "syn_top_ports"), step(2, "service_version")]
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), linked_attack_step=2)
    assert rubric_severity(f, state_with([f], steps)) == "high"


def test_not_high_service_version_as_first_step():
    # Nothing ran before it, so it is not "fingerprinting after a scan".
    steps = [step(1, "service_version")]
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1000001,), linked_attack_step=1)
    assert rubric_severity(f, state_with([f], steps)) == "low"


def test_not_high_for_plain_scan_type_after_earlier_step():
    # Only service_version and os_detect are fingerprinting; syn scans are not.
    steps = [step(1, "ping_sweep"), step(2, "syn_top_ports")]
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1000001,), linked_attack_step=2)
    assert rubric_severity(f, state_with([f], steps)) == "low"


# -------------------------------------------------------- cfg and defaults
def test_cfg_none_uses_module_defaults():
    f_scan = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), gid=122)
    # Far outside the 60 s window, so the two findings do not make a "high" pair.
    f_icmp = finding("F-002", "10.0.0.1", "10.0.0.3", t=500, sids=(1000001,))
    state = state_with([f_scan, f_icmp])
    assert rubric_severity(f_scan, state, None) == "medium"   # default gid 122
    assert rubric_severity(f_icmp, state, None) == "low"
    assert rubric_severity(f_scan, state) == rubric_severity(f_scan, state, None)


def test_module_defaults_match_settings():
    section = SETTINGS["response"]
    assert tuple(section["scan_gids"]) == DEFAULT_SCAN_GIDS
    assert section["rubric_window_s"] == DEFAULT_WINDOW_S


def test_empty_or_bad_response_section_falls_back_to_defaults():
    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), gid=122)
    state = state_with([f])
    assert rubric_severity(f, state, {}) == "medium"
    assert rubric_severity(f, state, {"response": "not a mapping"}) == "medium"


def test_loader_puts_response_section_in_cfg(tmp_path):
    # Real loader, dry run, no .env: the new SETTINGS section must reach cfg.
    cfg = load_config(types.SimpleNamespace(dry_run=True), env_file=tmp_path / "missing.env")
    assert list(cfg["response"]["scan_gids"]) == [122]
    assert cfg["response"]["rubric_window_s"] == 60

    f = finding("F-001", "10.0.0.1", "10.0.0.2", sids=(1,), gid=122)
    assert rubric_severity(f, state_with([f]), cfg) == "medium"


# ------------------------------------------------------------- robustness
def test_missing_keys_and_none_never_raise():
    state = {}
    cases = [
        ({}, {}),
        ({"src": "10.0.0.1"}, {}),
        ({"id": "F-001", "dst": "10.0.0.2"}, state),
        (finding("F-001", "10.0.0.1", "10.0.0.2"), None),
        (None, state),
        (finding("F-001", "10.0.0.1", "10.0.0.2"), {"findings": "bad"}),
        (finding("F-001", "10.0.0.1", "10.0.0.2"), {"findings": [None, "x", 3]}),
        (finding("F-001", "10.0.0.1", "10.0.0.2", linked_attack_step="x"),
         {"attack": {"steps": [{"step": 1}]}}),
        (finding("F-001", "10.0.0.1", "10.0.0.2", linked_attack_step=1),
         {"attack": {"steps": [{"step": 1, "args": None}]}}),
        (finding("F-001", "10.0.0.1", "10.0.0.2", snort_sids=None), state),
    ]
    for f, s in cases:
        severity = rubric_severity(f, s)
        assert severity in SEVERITIES


def test_missing_key_is_absent_not_an_error():
    # No src: only this finding's own dst counts, so it is not high (a scan: medium).
    f = {"id": "F-001", "dst": "10.0.0.2", "snort_sids": [1], "gid": 122}
    other = {"id": "F-002", "dst": "10.0.0.3", "snort_sids": [1], "gid": 122, "last_seen": at(1)}
    assert rubric_severity(f, state_with([f, other])) == "medium"


def test_bad_timestamps_are_skipped():
    # Port scans (gid 122), so only the junk times keep this from being high.
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122)
    f2 = {"id": "F-002", "src": "10.0.0.1", "dst": "10.0.0.3", "snort_sids": [1], "gid": 122,
          "last_seen": "not a time"}          # junk time: cannot be placed in the window
    f3 = {"id": "F-003", "src": "10.0.0.1", "dst": "10.0.0.3", "snort_sids": [1], "gid": 122,
          "last_seen": 12345}                 # not even a string
    assert rubric_severity(f1, state_with([f1, f2, f3])) == "medium"


def test_first_seen_is_used_when_last_seen_is_missing():
    f1 = finding("F-001", "10.0.0.1", "10.0.0.2", t=0, sids=(1,), gid=122)
    f2 = {"id": "F-002", "src": "10.0.0.1", "dst": "10.0.0.3", "snort_sids": [1], "gid": 122,
          "first_seen": at(30)}               # no last_seen: first_seen is the time
    assert rubric_severity(f1, state_with([f1, f2])) == "high"


def test_missing_own_timestamp_counts_only_own_dst():
    f1 = {"id": "F-001", "src": "10.0.0.1", "dst": "10.0.0.2", "snort_sids": [1], "gid": 122}
    f2 = finding("F-002", "10.0.0.1", "10.0.0.3", t=0, sids=(1,), gid=122)
    assert rubric_severity(f1, state_with([f1, f2])) == "medium"

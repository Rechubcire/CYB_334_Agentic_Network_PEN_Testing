"""
Tests for the Monitoring Agent: Snort time parsing, alerts -> findings
grouping, finding -> attack step linking, the optional labeler and the tick.
No Snort, VM or API key needed.
"""

import json

import pytest

from agents.monitoring import findings as fd
from agents.monitoring.labeler import label_findings
from agents.monitoring.tick import monitoring_tick
from ids.alerts import AlertReader, parse_snort_time
from tests.fakes import FakeLLM
from tests.test_controller import cfg, events, open_log, reply, state  # noqa: F401  fixtures


@pytest.fixture(autouse=True)
def fresh_groups():
    fd.reset_groups()
    yield
    fd.reset_groups()


def alert(t, sid=1, dst="10.0.0.2", src="10.0.0.1", msg="(port_scan) TCP portscan"):
    return {"time": f"2026-11-30T18:20:{t:06.3f}+00:00", "src": src, "dst": dst,
            "dst_port": 80, "proto": "TCP", "gid": 122, "sid": sid, "msg": msg}


def step(state, n, started, ended, target="10.0.0.2", scan_type="syn_top_ports"):
    state["attack"]["steps"].append({
        "step": n, "tool": "nmap_scan", "args": {"target": target, "scan_type": scan_type},
        "reason": "r", "started_at": f"2026-11-30T18:{started}+00:00",
        "ended_at": f"2026-11-30T18:{ended}+00:00" if ended else None, "outcome": "ok"})


# ================================================================ snort time
def test_parse_snort_time():
    assert parse_snort_time("11/30-18:20:05.123456", 2026) == "2026-11-30T18:20:05.123+00:00"
    assert parse_snort_time("26/11/30-18:20:05", 2025) == "2026-11-30T18:20:05.000+00:00"
    with pytest.raises(ValueError):
        parse_snort_time("garbage", 2026)


# ============================================================ build_findings
def test_alerts_inside_the_window_are_one_finding(cfg, state):
    new = fd.build_findings(cfg, [alert(1), alert(3), alert(9)], state)
    assert len(new) == 1 and new[0]["alert_count"] == 3
    assert new[0]["first_seen"].endswith("01.000+00:00") and new[0]["last_seen"].endswith("09.000+00:00")
    assert new[0]["id"] == "F-001" and state["findings"] == new


def test_gap_longer_than_window_starts_a_new_finding(cfg, state):
    new = fd.build_findings(cfg, [alert(1), alert(30)], state)
    assert [f["id"] for f in new] == ["F-001", "F-002"]


def test_different_sid_or_dst_is_a_different_finding(cfg, state):
    new = fd.build_findings(cfg, [alert(1), alert(2, sid=1000010), alert(3, dst="10.0.0.3")], state)
    assert len(new) == 3


def test_group_continues_across_ticks_and_only_new_ones_are_returned(cfg, state):
    fd.build_findings(cfg, [alert(1)], state)
    again = fd.build_findings(cfg, [alert(5)], state)
    assert again == [] and state["findings"][0]["alert_count"] == 2


def test_new_run_never_extends_an_old_runs_group(cfg, state):
    fd.OPEN_GROUPS[("10.0.0.1", "10.0.0.2", 1)] = {"alert_count": 99, "last_seen": alert(1)["time"]}
    new = fd.build_findings(cfg, [alert(2)], state)          # state has no findings yet
    assert len(new) == 1 and new[0]["alert_count"] == 1


def test_findings_are_logged(cfg, state, open_log):
    fd.build_findings(cfg, [alert(1)], state)
    assert events(state, "finding")[0]["id"] == "F-001"


# ============================================================== link_to_step
def test_links_to_the_step_that_covers_it(cfg, state):
    step(state, 1, "19:00.000", "19:10.000")
    step(state, 2, "20:00.000", "20:04.000")
    new = fd.build_findings(cfg, [alert(2)], state)
    assert new[0]["linked_attack_step"] == 2


def test_alert_within_slack_after_the_step_still_links(cfg, state):
    step(state, 1, "19:40.000", "19:50.000")                 # ended 15 s before the alert
    assert fd.build_findings(cfg, [alert(5)], state)[0]["linked_attack_step"] == 1


def test_wrong_target_or_too_late_is_unexplained(cfg, state):
    step(state, 1, "20:00.000", "20:02.000", target="10.0.0.3")
    step(state, 2, "10:00.000", "10:05.000")                 # 10 minutes earlier
    assert fd.build_findings(cfg, [alert(4)], state)[0]["linked_attack_step"] is None


def test_ping_sweep_of_the_subnet_covers_every_host(cfg, state):
    step(state, 1, "20:00.000", "20:03.000", target="10.0.0.0/24", scan_type="ping_sweep")
    new = fd.build_findings(cfg, [alert(1, dst="10.0.0.3")], state)
    assert new[0]["linked_attack_step"] == 1


def test_step_still_running_links(cfg, state, monkeypatch):
    monkeypatch.setattr(fd, "now_iso", lambda: "2026-11-30T18:20:05.000+00:00")
    step(state, 1, "20:00.000", None)
    assert fd.build_findings(cfg, [alert(1)], state)[0]["linked_attack_step"] == 1


# ================================================================== labeler
def test_labels_default_to_the_snort_message(cfg, state):
    new = fd.build_findings(cfg, [alert(1)], state)
    label_findings(cfg, new, state)
    assert new[0]["label"] == "(port_scan) TCP portscan"


def test_llm_labels_strip_fences_and_fall_back(cfg, state):
    cfg["monitoring"]["label_with_llm"] = True
    new = fd.build_findings(cfg, [alert(1), alert(2, dst="10.0.0.3")], state)
    text = '```json\n{"F-001": "SYN port scan of web host", "F-002": "' + "word " * 20 + '"}\n```'
    fake = FakeLLM([reply(text)])
    label_findings(cfg, new, state, fake)
    assert new[0]["label"] == "SYN port scan of web host"
    assert new[1]["label"] == new[1]["msg"]                   # too long -> msg
    assert fake.sent[0]["agent"] == "monitoring"


def test_llm_bad_json_falls_back_to_msg(cfg, state):
    cfg["monitoring"]["label_with_llm"] = True
    new = fd.build_findings(cfg, [alert(1)], state)
    label_findings(cfg, new, state, FakeLLM([reply("I think it's a scan.")]))
    assert new[0]["label"] == new[0]["msg"]


# ===================================================================== tick
def snort_line(ts, dst="10.0.0.2", sid=1):
    return json.dumps({"timestamp": ts, "src_addr": "10.0.0.1", "src_port": 4000,
                       "dst_addr": dst, "dst_port": 80, "proto": "TCP", "gid": 122,
                       "sid": sid, "rev": 1, "msg": "(port_scan) TCP portscan", "priority": 3})


def test_tick_reads_new_alerts_into_findings(cfg, state, tmp_path, open_log):
    path = tmp_path / "alert_json.txt"
    reader = AlertReader(path=path)
    assert monitoring_tick(cfg, reader, state) == []                 # no file yet
    path.write_text(snort_line("11/30-18:20:01.000000") + "\n" + snort_line("11/30-18:20:02.000000") + "\n")
    new = monitoring_tick(cfg, reader, state)
    assert len(new) == 1 and new[0]["alert_count"] == 2 and new[0]["label"]
    assert events(state, "alerts")[-1]["count"] == 2
    with open(path, "a") as fh:
        fh.write(snort_line("11/30-18:20:03.000000", dst="10.0.0.3") + "\n")
    assert [f["dst"] for f in monitoring_tick(cfg, reader, state)] == ["10.0.0.3"]

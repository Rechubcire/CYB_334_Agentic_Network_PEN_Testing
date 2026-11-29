"""
Regression tests for two findings bugs:
  * port-scan findings were rated "low" because findings never stored the alert gid;
  * back-to-back scans of the same host merged into one finding linked to the first step.
"""

import pytest

from agents.monitoring import findings as fd
from agents.response.rubric import rubric_severity
from controller.metrics import compute_metrics
from controller.state import summary_for
from tests.test_controller import cfg, events, open_log, state  # noqa: F401  fixtures
from tests.test_monitoring import alert, step


@pytest.fixture(autouse=True)
def fresh_groups():
    fd.reset_groups()
    yield
    fd.reset_groups()


def test_gid_is_stored_and_port_scan_is_rated_medium(cfg, state):
    new = fd.build_findings(cfg, [alert(1)], state)          # gid 122, sid 1, "(port_scan)"
    assert new[0]["snort_gids"] == [122]
    assert rubric_severity(new[0], state, cfg) == "medium"


def test_same_sid_in_different_gids_are_different_findings(cfg, state):
    other = dict(alert(2), gid=116)                          # 116:1 vs 122:1
    new = fd.build_findings(cfg, [alert(1), other], state)
    assert len(new) == 2
    assert [f["snort_gids"] for f in new] == [[122], [116]]


def test_gid_reaches_the_agents_finding_view(cfg, state):
    fd.build_findings(cfg, [alert(1)], state)
    state["findings"][0]["label"] = "x"
    assert '"snort_gids":[122]' in summary_for("response", state)


def test_back_to_back_scans_of_one_host_are_separate_findings(cfg, state):
    step(state, 1, "20:00.000", "20:03.000", scan_type="syn_top_ports")
    step(state, 2, "20:08.000", "20:10.000", scan_type="fragmented_syn")
    alerts = [alert(1), alert(2), alert(8.5), alert(9)]       # gaps all < group_window_s
    new = fd.build_findings(cfg, alerts, state)
    assert [(f["linked_attack_step"], f["alert_count"]) for f in new] == [(1, 2), (2, 2)]
    m = compute_metrics(state)
    assert m["per_technique"]["syn_top_ports"]["detected"] is True
    assert m["per_technique"]["fragmented_syn"]["detected"] is True

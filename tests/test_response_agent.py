"""
Tests for the Response Agent: OVS block/unblock (flows.py) and one response
turn (agent.py).  (Owner: R3)

No root, no VM, no API key: subprocess.run is replaced by a fake ovs-ofctl that
keeps a set of flows and prints dump-flows in the real format, and the model is
a tests.fakes.FakeLLM with scripted replies.
"""

import json
import subprocess
from types import SimpleNamespace

import pytest

from agents.response import agent as ra
from agents.response import flows
from controller import metrics, state as st
from tests.fakes import FakeLLM
from tests.test_controller import make_cfg, reply   # same config / reply builders as the controller tests

ATTACKER = "10.0.0.1"


# ----------------------------------------------------------------- fake ovs
class FakeOvs:
    """Stands in for subprocess.run(["ovs-ofctl", ...]).  Remembers every argv
    it was called with and the set of priority-100 drop flows (by nw_src)."""

    def __init__(self):
        self.flows: set[str] = set()
        self.calls: list[list[str]] = []
        self.add_works = True            # False: add-flow "succeeds" but installs nothing

    def dump(self) -> str:
        lines = ["NXST_FLOW reply (xid=0x4):",
                 " cookie=0x0, duration=90.1s, table=0, n_packets=10, n_bytes=840, priority=0 actions=NORMAL"]
        for ip in sorted(self.flows):
            lines.append(f" cookie=0x0, duration=3.2s, table=0, n_packets=0, n_bytes=0, "
                         f"priority=100,ip,nw_src={ip} actions=drop")
        return "\n".join(lines) + "\n"

    def run(self, argv, **kwargs):
        assert isinstance(argv, list) and kwargs.get("shell") is not True    # never a shell string
        self.calls.append(list(argv))
        out = ""
        if argv[1] == "add-flow":
            match = argv[3]
            if self.add_works:
                self.flows.add(match.split("nw_src=")[1].split(",")[0])
        elif argv[1] == "--strict" and argv[2] == "del-flows":
            self.flows.discard(argv[4].split("nw_src=")[1])
        elif argv[1] == "dump-flows":
            out = self.dump()
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")


@pytest.fixture
def ovs(monkeypatch):
    fake = FakeOvs()
    monkeypatch.setattr(flows.subprocess, "run", fake.run)
    return fake


@pytest.fixture
def cfg(tmp_path):
    return make_cfg(tmp_path)


@pytest.fixture
def state(cfg):
    return st.new_state(cfg)


@pytest.fixture
def open_log(cfg, state):
    from controller import log
    log.open_log(state["run_id"], cfg["paths"]["logs_dir"], echo=False)
    yield
    log.close_log()


def block_args(ip=ATTACKER, reason="port scan of two hosts"):
    return {"src_ip": ip, "reason": reason}


# ------------------------------------------------------------ check_* refusals
def test_check_block_ok(cfg, state):
    assert flows.check_block_args(cfg, block_args(), state) == "ok"


@pytest.mark.parametrize("ip", ["10.0.0.2", "8.8.8.8", "10.0.0.256", "", None, "10.0.0.1/32"])
def test_check_block_refuses_bad_addresses(cfg, state, ip):
    assert flows.check_block_args(cfg, block_args(ip=ip), state) != "ok"


@pytest.mark.parametrize("reason", ["", "   ", None, 5])
def test_check_block_refuses_empty_reason(cfg, state, reason):
    assert flows.check_block_args(cfg, block_args(reason=reason), state) != "ok"


def test_check_unblock_needs_an_active_block(cfg, state):
    assert flows.check_unblock_args(cfg, {"src_ip": ATTACKER}, state) != "ok"
    state["active_blocks"][ATTACKER] = {"applied_at": "x", "reason": "r"}
    assert flows.check_unblock_args(cfg, {"src_ip": ATTACKER}, state) == "ok"


def test_check_unblock_refuses_target_and_outside_ip(cfg, state):
    state["active_blocks"]["10.0.0.2"] = {}
    state["active_blocks"]["8.8.8.8"] = {}
    assert flows.check_unblock_args(cfg, {"src_ip": "10.0.0.2"}, state) != "ok"
    assert flows.check_unblock_args(cfg, {"src_ip": "8.8.8.8"}, state) != "ok"


# ------------------------------------------------------------ dump parsing
def test_has_drop_flow_matches_whole_ip_only():
    dump = ("priority=100,ip,nw_src=10.0.0.10 actions=drop\n"
            "priority=100,ip,nw_src=10.0.0.1 actions=NORMAL\n")
    assert flows._has_drop_flow(dump, "10.0.0.10") is True
    assert flows._has_drop_flow(dump, "10.0.0.1") is False     # prefix of .10, and the other action isn't drop
    assert flows._has_drop_flow("priority=50,ip,nw_src=10.0.0.1 actions=drop", "10.0.0.1") is False


def test_drop_flow_sources_lists_priority_100_only():
    dump = ("priority=0 actions=NORMAL\n"
            "priority=100,ip,nw_src=10.0.0.1 actions=drop\n"
            "priority=200,ip,nw_src=10.0.0.9 actions=drop\n")
    assert flows._drop_flow_sources(dump) == ["10.0.0.1"]


# ------------------------------------------------------------ block / unblock
def test_block_host_installs_flow_and_records_it(cfg, state, ovs):
    args = {**block_args(), "finding_ids": ["F-001"]}
    result = flows.block_host(cfg, args, state)
    assert not result.is_error and result.summary["summary"] == f"blocked {ATTACKER} on s1"
    assert ovs.flows == {ATTACKER}
    # exact argument lists, switch name from the config
    assert ["ovs-ofctl", "add-flow", "s1", "priority=100,ip,nw_src=10.0.0.1,actions=drop"] in ovs.calls
    entry = state["active_blocks"][ATTACKER]
    assert entry["reason"] == "port scan of two hosts" and entry["finding_ids"] == ["F-001"]
    assert entry["applied_at"] == result.data["applied_at"]


def test_block_host_uses_switch_name_from_config(cfg, state, ovs):
    cfg["lab"]["switch"] = "s9"
    flows.block_host(cfg, block_args(), state)
    assert all(c[2] == "s9" for c in ovs.calls if c[1] == "add-flow")


def test_block_host_is_idempotent(cfg, state, ovs):
    flows.block_host(cfg, block_args(), state)
    before = len(ovs.calls)
    again = flows.block_host(cfg, block_args(), state)
    assert again.summary == {"ok": True, "summary": "already blocked"}
    assert len(ovs.calls) == before                      # no second add-flow


def test_block_host_reports_flow_not_installed(cfg, state, ovs):
    ovs.add_works = False
    result = flows.block_host(cfg, block_args(), state)
    assert result.is_error and result.summary["error"] == "flow not installed"
    assert state["active_blocks"] == {}


def test_block_ten_does_not_confirm_block_for_one(cfg, state, ovs):
    """.10 is already on the switch; adding .1 that silently fails must not look installed."""
    ovs.flows.add("10.0.0.10")
    ovs.add_works = False
    assert flows.block_host(cfg, block_args("10.0.0.1"), state).is_error


def test_unblock_host_removes_flow_and_record(cfg, state, ovs):
    flows.block_host(cfg, block_args(), state)
    result = flows.unblock_host(cfg, {"src_ip": ATTACKER}, state)
    assert not result.is_error and result.summary["summary"] == f"unblocked {ATTACKER}"
    assert ovs.flows == set() and state["active_blocks"] == {}
    assert ["ovs-ofctl", "--strict", "del-flows", "s1", "priority=100,ip,nw_src=10.0.0.1"] in ovs.calls


def test_unblock_host_not_blocked_is_an_error(cfg, state, ovs):
    result = flows.unblock_host(cfg, {"src_ip": ATTACKER}, state)
    assert result.is_error and result.summary["error"] == "not blocked"
    assert ovs.calls == []


def test_unblock_keeps_record_when_flow_survives(cfg, state, ovs, monkeypatch):
    flows.block_host(cfg, block_args(), state)
    monkeypatch.setattr(ovs, "run", lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, stdout=ovs.dump() if argv[1] == "dump-flows" else "", stderr=""))   # del-flows does nothing
    monkeypatch.setattr(flows.subprocess, "run", ovs.run)
    assert flows.unblock_host(cfg, {"src_ip": ATTACKER}, state).is_error
    assert ATTACKER in state["active_blocks"]


# ------------------------------------------------------------ cleanup_flows
def test_cleanup_removes_recorded_blocks(cfg, state, ovs):
    flows.block_host(cfg, block_args(), state)
    flows.cleanup_flows(cfg, state)
    assert ovs.flows == set() and state["active_blocks"] == {}


def test_cleanup_removes_stray_priority_100_flow(cfg, state, ovs, open_log):
    ovs.flows.add("10.0.0.7")                 # not in active_blocks (e.g. left by a crashed run)
    flows.cleanup_flows(cfg, state)
    assert ovs.flows == set()
    cleanup = [e for e in metrics.read_events(state, "cleanup")]
    assert cleanup and "10.0.0.7" in cleanup[-1]["flows_removed"]


def test_cleanup_does_not_raise_without_ovs(cfg, state, monkeypatch):
    def missing(argv, **kw):
        raise FileNotFoundError("ovs-ofctl")
    monkeypatch.setattr(flows.subprocess, "run", missing)
    state["active_blocks"][ATTACKER] = {"applied_at": "x", "reason": "r"}
    flows.cleanup_flows(cfg, state)           # must simply return
    assert ATTACKER in state["active_blocks"]  # could not be removed, and that is reported, not raised


def test_cleanup_does_not_raise_on_timeout(cfg, state, monkeypatch):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 1)
    monkeypatch.setattr(flows.subprocess, "run", slow)
    flows.cleanup_flows(cfg, state)


# ------------------------------------------------------------ parse_decisions
FINDINGS = [{"id": "F-001", "src": ATTACKER, "dst": "10.0.0.2"}, {"id": "F-002", "src": ATTACKER, "dst": "10.0.0.3"}]


def test_parse_decisions_coerces_reason_and_handles_non_list():
    assert ra.parse_decisions('{"finding_id": "F-001"}', FINDINGS) is None
    kept = ra.parse_decisions('[{"finding_id":"F-001","severity":"low","action":"none","reason":5},'
                              '{"finding_id":"F-002","severity":"low","action":"none"}, "junk"]', FINDINGS)
    assert [d["reason"] for d in kept] == ["5", ""]
    assert ra.parse_decisions(None, FINDINGS) is None
    assert ra.parse_decisions("[]", FINDINGS) == []


# ------------------------------------------------------------ response_turn
@pytest.fixture
def rubric_medium(monkeypatch):
    """Pin the rubric so these tests do not depend on rubric.py's rules."""
    monkeypatch.setattr(ra, "rubric_severity", lambda finding, state, cfg=None: "medium")


def decisions_json(*items):
    return json.dumps([{"finding_id": f, "severity": s, "action": a, "reason": "r"} for f, s, a in items])


def block_call(ip=ATTACKER, tool_id="t1"):
    return (tool_id, "block_host", {"src_ip": ip, "reason": "scan of two hosts"})


def test_response_turn_blocks_and_records(cfg, state, ovs, rubric_medium):
    llm = FakeLLM([reply(text="Blocking the scanner.", tools=[block_call()]),
                   reply(text=decisions_json(("F-001", "high", "block_host")))])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    r = state["responses"][0]
    assert r["id"] == "R-001" and r["finding_id"] == "F-001"
    assert r["action"] == "block_host" and r["severity"] == "high" and r["rubric_severity"] == "medium"
    assert r["approved_by"] == "auto"
    assert r["applied_at"] == state["active_blocks"][ATTACKER]["applied_at"]
    assert ovs.flows == {ATTACKER}
    # the task text carries the findings
    first = llm.sent[0]["messages"][0]["content"]
    assert "NEW FINDINGS:" in first and "F-001" in first


def test_response_turn_retries_once_on_bad_json(cfg, state, ovs, rubric_medium):
    llm = FakeLLM([reply(text="Sure, I will block it."),
                   reply(text=decisions_json(("F-001", "low", "monitor")))])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    assert state["responses"][0]["action"] == "monitor" and state["responses"][0]["severity"] == "low"
    # the retry continued the SAME conversation: RETRY_TEXT is the last user message
    retry_messages = llm.sent[1]["messages"]
    assert retry_messages[-1] == {"role": "user", "content": ra.RETRY_TEXT}
    assert retry_messages[0]["role"] == "user" and len(retry_messages) == 3
    assert state["counters"]["llm_calls"] == 2


def test_response_turn_defaults_to_monitor_after_two_bad_replies(cfg, state, ovs, rubric_medium):
    llm = FakeLLM([reply(text="not json"), reply(text="still not json")])
    ra.response_turn(cfg, FINDINGS, state, llm)
    assert [r["action"] for r in state["responses"]] == ["monitor", "monitor"]
    assert all(r["reason"] == "no decision returned" and r["severity"] == "medium"
               for r in state["responses"])
    assert [r["id"] for r in state["responses"]] == ["R-001", "R-002"]
    assert llm.replies == []                  # exactly one retry, no more


def test_response_turn_fills_in_missing_decisions(cfg, state, ovs, rubric_medium):
    llm = FakeLLM([reply(text=decisions_json(("F-002", "high", "monitor")))])
    ra.response_turn(cfg, FINDINGS, state, llm)
    by_finding = {r["finding_id"]: r for r in state["responses"]}
    assert by_finding["F-001"]["reason"] == "no decision returned"
    assert by_finding["F-002"]["severity"] == "high"


def test_block_decided_but_never_called_is_not_applied(cfg, state, ovs, rubric_medium, open_log):
    llm = FakeLLM([reply(text=decisions_json(("F-001", "high", "block_host")))])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    r = state["responses"][0]
    assert r["action"] == "block_host (not applied)" and r["applied_at"] is None
    assert ovs.flows == set()
    assert any(e.get("where") == "record_response" for e in metrics.read_events(state, "error"))


def test_existing_block_counts_as_applied(cfg, state, ovs, rubric_medium):
    state["active_blocks"][ATTACKER] = {"applied_at": "2026-11-30T10:00:00.000+00:00", "reason": "earlier"}
    llm = FakeLLM([reply(text=decisions_json(("F-001", "high", "block_host")))])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    r = state["responses"][0]
    assert r["action"] == "block_host" and r["applied_at"] == "2026-11-30T10:00:00.000+00:00"


def test_second_block_call_reports_the_original_time(cfg, state, ovs, rubric_medium):
    """block_host answers "already blocked" (no time in data): fall back to active_blocks."""
    flows.block_host(cfg, block_args(), state)
    first_time = state["active_blocks"][ATTACKER]["applied_at"]
    llm = FakeLLM([reply(text="again", tools=[block_call()]),
                   reply(text=decisions_json(("F-001", "high", "block_host")))])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    assert state["responses"][0]["applied_at"] == first_time


def test_refused_block_is_not_applied(cfg, state, ovs, rubric_medium):
    """A block aimed at a target host is refused by the scope check, so nothing is applied."""
    llm = FakeLLM([reply(text="blocking", tools=[block_call("10.0.0.2")]),
                   reply(text=decisions_json(("F-001", "high", "block_host")))])
    finding = {"id": "F-001", "src": "10.0.0.2", "dst": "10.0.0.3"}
    ra.response_turn(cfg, [finding], state, llm)
    assert state["responses"][0]["action"] == "block_host (not applied)"
    assert ovs.flows == set()


def test_rubric_disagreement_is_logged(cfg, state, ovs, rubric_medium, open_log):
    llm = FakeLLM([reply(text=decisions_json(("F-001", "high", "monitor")))])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    notes = [e for e in metrics.read_events(state, "decision") if e.get("note") == "rubric disagreement"]
    assert len(notes) == 1 and notes[0]["rubric_severity"] == "medium"


def test_record_response_agreement_logs_no_disagreement(cfg, state, rubric_medium, open_log):
    turn = SimpleNamespace(calls=[])
    ra.record_response(FINDINGS[0], {"severity": "medium", "action": "none", "reason": "r"}, turn, state, cfg)
    assert not [e for e in metrics.read_events(state, "decision") if e.get("note") == "rubric disagreement"]
    assert state["responses"][0]["applied_at"] is None

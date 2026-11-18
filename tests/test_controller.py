"""
Tests for the controller side: shared-state summaries, execute(), the model
client, the tool-calling loop, the approval gate, metrics, the report and
run_cycles.  (Owner: R4)

Nothing here needs root, a VM, the anthropic SDK or an API key.  Where a test
needs a model it uses tests.fakes.FakeLLM with scripted replies.
"""

import copy
import dataclasses
import json
from types import SimpleNamespace

import pytest

from config.settings import SCAN_TYPES, SETTINGS
from controller import approval, execute as ex, llm, log, metrics, report, state as st
from controller.agent_loop import AgentSpec, TurnResult, run_agent_turn
from tests.fakes import FakeLLM

KEY = "sk-ant-TESTKEY-1234567890"


# ------------------------------------------------------------------ fixtures
def make_cfg(tmp_path):
    """A plain-dict config shaped like load_config()'s result."""
    cfg = copy.deepcopy(SETTINGS)
    cfg["scan_types"] = copy.deepcopy(SCAN_TYPES)
    cfg["paths"]["logs_dir"] = str(tmp_path / "logs")
    cfg["paths"]["sample_run_dir"] = str(tmp_path / "logs" / "sample_run")
    cfg["flags"] = {"model": "fake-model", "model_choice": "dev", "response_enabled": True,
                    "approval_mode": "deny", "dry_run": True, "save_sample": False,
                    "check_api": False}
    cfg["secrets"] = {"anthropic_api_key": KEY}
    return cfg


@pytest.fixture
def cfg(tmp_path):
    return make_cfg(tmp_path)


@pytest.fixture
def state(cfg):
    return st.new_state(cfg)


@pytest.fixture
def open_log(cfg, state):
    """An open decision log for the test; closed (and the module global reset) afterwards."""
    log.open_log(state["run_id"], cfg["paths"]["logs_dir"], secrets=[KEY], echo=False)
    yield
    log.close_log()


def events(state, name):
    return metrics.read_events(state, name)


def reply(text=None, tools=(), stop="end_turn", tokens=(10, 5)):
    """A scripted model reply shaped like the SDK's response object."""
    content = []
    if text is not None:
        content.append(SimpleNamespace(type="text", text=text))
    for tool_id, name, args in tools:
        content.append(SimpleNamespace(type="tool_use", id=tool_id, name=name, input=args))
    return SimpleNamespace(content=content, stop_reason=stop,
                           usage=SimpleNamespace(input_tokens=tokens[0], output_tokens=tokens[1]))


def add_step(state, n, tool="nmap_scan", args=None, outcome="ok", reason="because", started="2026-11-30T10:00:00.000+00:00"):
    state["attack"]["steps"].append({
        "step": n, "tool": tool, "args": args or {"target": "10.0.0.2", "scan_type": "syn_top_ports"},
        "reason": reason, "started_at": started, "ended_at": started,
        "result_summary": {"hosts": []}, "outcome": outcome})
    state["counters"]["steps"] = n


def add_finding(state, fid, step, first_seen, sids=(1000010,)):
    state["findings"].append({"id": fid, "src": "10.0.0.1", "dst": "10.0.0.2",
                              "snort_sids": list(sids), "msg": "LAB test", "alert_count": 3,
                              "first_seen": first_seen, "last_seen": first_seen,
                              "label": None, "linked_attack_step": step})


# =============================================================== state summaries
def test_attack_summary_has_what_the_agent_needs(state):
    for n in range(1, 6):
        add_step(state, n)
    state["warnings"].append("you repeated yourself")
    data = json.loads(st.summary_for("attack", state))
    assert data["targets"] == ["10.0.0.2", "10.0.0.3"]
    assert [s["step"] for s in data["last_steps"]] == [3, 4, 5]          # last three only
    assert data["steps_left"] == state["limits"]["max_steps"] - 5
    assert data["warnings"] == ["you repeated yourself"]


def test_summary_never_changes_the_state(state):
    state["warnings"].append("w")
    before = copy.deepcopy(state)
    st.summary_for("attack", state)
    assert state == before


def test_summary_is_capped_and_drops_the_oldest_step_first(state):
    for n in range(1, 4):                       # args are not shortened, so 3 big ones overflow the cap
        add_step(state, n, args={"target": "10.0.0.2", "scan_type": "syn_top_ports", "pad": "x" * 1800})
    text = st.summary_for("attack", state)
    assert len(text) <= st.SUMMARY_MAX_CHARS
    kept = [s["step"] for s in json.loads(text)["last_steps"]]
    assert kept == [2, 3]                        # the OLDEST step went first


def test_summary_cuts_a_long_result_to_one_line(state):
    add_step(state, 1)
    state["attack"]["steps"][0]["result_summary"] = {"blob": "y" * 1000}
    data = json.loads(st.summary_for("attack", state))
    assert len(data["last_steps"][0]["result"]) <= st.SHORT_RESULT_CHARS


def test_response_summary_lists_only_unanswered_findings(state):
    add_finding(state, "F-001", 1, "2026-11-30T10:00:01.000+00:00")
    add_finding(state, "F-002", 1, "2026-11-30T10:00:02.000+00:00")
    state["responses"].append({"id": "R-001", "finding_id": "F-001", "severity": "low",
                               "action": "monitor", "reason": "r"})
    data = json.loads(st.summary_for("response", state))
    assert [f["id"] for f in data["new_findings"]] == ["F-002"]
    assert data["attacker"] == "10.0.0.1" and data["targets"] == ["10.0.0.2", "10.0.0.3"]
    assert [r["id"] for r in data["last_responses"]] == ["R-001"]


def test_monitoring_summary_is_unlabeled_findings_only(state):
    add_finding(state, "F-001", 1, "2026-11-30T10:00:01.000+00:00")
    add_finding(state, "F-002", 1, "2026-11-30T10:00:02.000+00:00")
    state["findings"][0]["label"] = "port scan"
    data = json.loads(st.summary_for("monitoring", state))
    assert [f["id"] for f in data["findings"]] == ["F-002"]
    assert "label" not in data["findings"][0]


def test_summary_has_no_secrets_and_unknown_agent_is_an_error(state):
    assert KEY not in st.summary_for("attack", state)
    with pytest.raises(ValueError):
        st.summary_for("nobody", state)


# ============================================================ argument validation
SCHEMA = {"type": "object",
          "properties": {"target": {"type": "string"},
                         "scan_type": {"type": "string", "enum": ["a", "b"]},
                         "ports": {"type": "array", "minItems": 1, "maxItems": 2,
                                   "items": {"type": "integer", "minimum": 1, "maximum": 65535}}},
          "required": ["target", "scan_type"]}


@pytest.mark.parametrize("args,ok", [
    ({"target": "x", "scan_type": "a"}, True),
    ({"target": "x", "scan_type": "a", "ports": [80]}, True),
    ({"scan_type": "a"}, False),                              # missing required
    ({"target": "x", "scan_type": "c"}, False),               # not in enum
    ({"target": 5, "scan_type": "a"}, False),                 # wrong type
    ({"target": "x", "scan_type": "a", "ports": [True]}, False),   # bool is not an int
    ({"target": "x", "scan_type": "a", "ports": [0]}, False),
    ({"target": "x", "scan_type": "a", "ports": [1, 2, 3]}, False),
    ({"target": "x", "scan_type": "a", "ports": []}, False),
    ({"target": "x", "scan_type": "a", "extra": 1}, True),    # unknown extras are ignored
    ("not a dict", False),
])
def test_validate_args(args, ok):
    assert (ex.validate_args(args, SCHEMA) == []) is ok


# ===================================================================== execute()
def fake_tool(monkeypatch, handler, scope=None, name="nmap_scan"):
    """Point a registry tool at test handlers (scope check lives in this module)."""
    tool = dataclasses.replace(ex.REGISTRY[name], scope_check="tests.test_controller:" + scope if scope else None)
    monkeypatch.setitem(ex.REGISTRY, name, tool)
    monkeypatch.setitem(ex.HANDLER_OVERRIDES, name, handler)


def scope_ok(cfg, args, state):
    return "ok"


def scope_no(cfg, args, state):
    return "target is not in the lab"


def scope_boom(cfg, args, state):
    raise RuntimeError("boom")


GOOD = {"id": "t1", "tool": "nmap_scan", "args": {"target": "10.0.0.2", "scan_type": "syn_top_ports"}}


def test_execute_happy_path_counts_and_logs(cfg, state, open_log, monkeypatch):
    seen = {}

    def handler(c, args, s):
        seen["args"] = dict(args)
        return ex.ToolResult(summary={"hosts": 1}, raw_file="x.xml")

    fake_tool(monkeypatch, handler, "scope_ok")
    result = ex.execute(cfg, "attack", GOOD, state)
    assert result.summary == {"hosts": 1} and not result.is_error
    assert seen["args"]["target"] == "10.0.0.2"
    assert state["counters"]["tool_calls"] == 1 and state["counters"]["refusals"] == 0
    assert [e["tool"] for e in events(state, "tool_request")] == ["nmap_scan"]
    done = events(state, "tool_result")[0]
    assert done["raw_file"] == "x.xml" and "duration_s" in done


@pytest.mark.parametrize("request_,reason", [
    ({"id": "1", "tool": "rm_rf", "args": {}}, "no such tool"),
    ({"id": "1", "tool": None, "args": {}}, "no such tool"),
    ({"id": "1", "tool": "block_host", "args": {"src_ip": "10.0.0.1", "reason": "r"}}, "not allowed"),  # attack agent
    ({"id": "1", "tool": "nmap_scan", "args": {"target": "10.0.0.2"}}, "bad arguments"),
    ({"id": "1", "tool": "nmap_scan", "args": {"target": "10.0.0.2", "scan_type": "rm -rf"}}, "bad arguments"),
])
def test_execute_refuses_and_counts(cfg, state, open_log, request_, reason):
    result = ex.execute(cfg, "attack", request_, state)
    assert result.is_error and reason in result.summary["error"]
    assert state["counters"]["refusals"] == 1 and state["counters"]["tool_calls"] == 0
    assert events(state, "refusal")[0]["reason"].startswith(reason) or reason in events(state, "refusal")[0]["reason"]


def test_execute_scope_refusal_never_runs_the_handler(cfg, state, monkeypatch):
    ran = []
    fake_tool(monkeypatch, lambda c, a, s: ran.append(1), "scope_no")
    result = ex.execute(cfg, "attack", GOOD, state)
    assert result.is_error and "not in the lab" in result.summary["error"] and not ran


def test_execute_crashing_scope_check_is_a_refusal_not_a_yes(cfg, state, monkeypatch):
    ran = []
    fake_tool(monkeypatch, lambda c, a, s: ran.append(1), "scope_boom")
    result = ex.execute(cfg, "attack", GOOD, state)
    assert result.is_error and "scope check failed" in result.summary["error"] and not ran


def test_execute_unwritten_stub_propagates(cfg, state, monkeypatch):
    def stub(c, a, s):
        raise NotImplementedError("TODO(R2): something")
    monkeypatch.setitem(ex.HANDLER_OVERRIDES, "nmap_scan", stub)
    monkeypatch.setitem(ex.REGISTRY, "nmap_scan", dataclasses.replace(ex.REGISTRY["nmap_scan"], scope_check=None))
    with pytest.raises(NotImplementedError):
        ex.execute(cfg, "attack", GOOD, state)


def test_execute_run_wide_budget(cfg, state, monkeypatch):
    fake_tool(monkeypatch, lambda c, a, s: ex.ToolResult(summary="ok"), "scope_ok")
    state["counters"]["tool_calls"] = state["limits"]["max_steps"] * 3
    result = ex.execute(cfg, "attack", GOOD, state)
    assert result.is_error and "budget" in result.summary["error"]


def test_execute_handler_exception_becomes_an_error_result(cfg, state, open_log, monkeypatch):
    def handler(c, a, s):
        raise RuntimeError("nmap exploded")
    fake_tool(monkeypatch, handler, "scope_ok")
    result = ex.execute(cfg, "attack", GOOD, state)
    assert result.is_error and "tool failed: nmap exploded" in result.summary["error"]
    assert events(state, "error")                       # logged, not raised


def test_execute_timeout(cfg, state, monkeypatch):
    import time
    fake_tool(monkeypatch, lambda c, a, s: time.sleep(5), "scope_ok")
    monkeypatch.setattr(ex, "TIMEOUT_GRACE_S", 0)
    cfg["scan_types"]["syn_top_ports"]["timeout_key"] = "scapy_s"
    cfg["timeouts"]["scapy_s"] = 0.1
    result = ex.execute(cfg, "attack", GOOD, state)
    assert result.is_error and "timed out" in result.summary["error"]


def test_intrusive_scan_is_refused_when_approval_is_denied(cfg, state, monkeypatch):
    ran = []
    fake_tool(monkeypatch, lambda c, a, s: ran.append(1), "scope_ok")
    req = {"id": "1", "tool": "nmap_scan", "args": {"target": "10.0.0.2", "scan_type": "os_detect"}}
    result = ex.execute(cfg, "attack", req, state)          # approval_mode is "deny" in the fixture
    assert result.is_error and "denied by operator" in result.summary["error"] and not ran
    assert state["approvals"][0]["approved"] is False


def test_get_state_summary_tool_returns_the_agents_own_view(cfg, state):
    result = ex.execute(cfg, "attack", {"id": "1", "tool": "get_state_summary", "args": {}}, state)
    assert not result.is_error and "steps_left" in result.summary


def test_request_human_approval_tool(cfg, state):
    req = {"id": "1", "tool": "request_human_approval",
           "args": {"action": "exploit h2", "justification": "demo"}}
    result = ex.execute(cfg, "response", req, state)
    assert result.summary == {"approved": False, "by": "auto-deny"} and not result.is_error
    blank = dict(req, args={"action": "  ", "justification": "demo"})
    assert ex.execute(cfg, "response", blank, state).is_error


# ===================================================================== llm client
class FakeAnthropic:
    """Stands in for the anthropic module inside controller.llm."""
    class RateLimitError(Exception): ...
    class InternalServerError(Exception): ...
    class APIConnectionError(Exception): ...
    class APITimeoutError(APIConnectionError): ...
    class AuthenticationError(Exception): ...
    class PermissionDeniedError(Exception): ...
    class BadRequestError(Exception): ...
    class NotFoundError(Exception): ...


@pytest.fixture
def fake_sdk(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "anthropic", FakeAnthropic)
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)
    return FakeAnthropic


def test_call_model_counts_tokens_and_logs(cfg, state, open_log, fake_sdk, monkeypatch):
    monkeypatch.setattr(llm, "_send", lambda *a, **k: reply("hi", tokens=(100, 20)))
    llm.call_model(cfg, "attack", "sys", [], [], state)
    assert (state["counters"]["tokens_in"], state["counters"]["tokens_out"],
            state["counters"]["llm_calls"]) == (100, 20, 1)
    assert events(state, "llm_call")[0]["stop_reason"] == "end_turn"


def test_call_model_retries_then_succeeds(cfg, state, fake_sdk, monkeypatch):
    calls = []

    def flaky(*a, **k):
        calls.append(1)
        if len(calls) < 3:
            raise fake_sdk.RateLimitError("slow down")
        return reply("ok")
    monkeypatch.setattr(llm, "_send", flaky)
    assert llm.call_model(cfg, "attack", "s", [], [], state) is not None
    assert len(calls) == 3


def test_call_model_gives_up_after_three_tries(cfg, state, fake_sdk, monkeypatch):
    calls = []

    def always(*a, **k):
        calls.append(1)
        raise fake_sdk.APITimeoutError("t")
    monkeypatch.setattr(llm, "_send", always)
    with pytest.raises(llm.LLMUnavailable):
        llm.call_model(cfg, "attack", "s", [], [], state)
    assert len(calls) == 3


def test_call_model_bad_key_is_fatal_without_retry(cfg, state, fake_sdk, monkeypatch):
    calls = []

    def bad(*a, **k):
        calls.append(1)
        raise fake_sdk.AuthenticationError("bad key")
    monkeypatch.setattr(llm, "_send", bad)
    with pytest.raises(llm.LLMFatal):
        llm.call_model(cfg, "attack", "s", [], [], state)
    assert len(calls) == 1


def test_call_model_budget(cfg, state, fake_sdk, monkeypatch):
    monkeypatch.setattr(llm, "_send", lambda *a, **k: pytest.fail("must not call the API"))
    state["counters"]["tokens_in"] = cfg["limits"]["max_tokens_per_run"]
    with pytest.raises(llm.BudgetExceeded):
        llm.call_model(cfg, "attack", "s", [], [], state)


# ================================================================== agent loop
def spec(one_tool=True):
    return AgentSpec(name="attack", system_prompt="sys", tools=[], one_tool_per_reply=one_tool)


def test_turn_with_one_tool_then_final_answer(cfg, state, open_log):
    fake = FakeLLM([
        reply("The sweep found hosts, so I'll scan h2.", [("t1", "get_state_summary", {})]),
        reply("DONE all ports have versions"),
    ])
    turn = run_agent_turn(cfg, spec(), "Pick a step.", state, fake)
    assert turn.reason == "The sweep found hosts, so I'll scan h2."
    assert turn.final_text == "DONE all ports have versions"
    assert turn.count == 1 and len(turn.calls) == 1
    # second call carried a tool_result with the SAME id as the tool_use
    last_user = fake.sent[1]["messages"][-1]
    assert last_user["role"] == "user"
    assert last_user["content"][0]["tool_use_id"] == "t1" and last_user["content"][0]["is_error"] is False
    assert events(state, "decision")[0]["final_text"] == "DONE all ports have versions"


def test_first_message_carries_the_state_and_clears_warnings(cfg, state):
    state["warnings"].append("stop repeating")
    fake = FakeLLM([reply("done")])
    run_agent_turn(cfg, spec(), "Pick a step.", state, fake)
    first = fake.sent[0]["messages"][0]["content"]
    assert first.startswith("Pick a step.") and "STATE:" in first and "stop repeating" in first
    assert state["warnings"] == []                       # shown once, then cleared


def test_every_tool_use_gets_exactly_one_result_even_when_skipped(cfg, state):
    fake = FakeLLM([
        reply("two at once", [("a", "get_state_summary", {}), ("b", "get_state_summary", {})]),
        reply("ok"),
    ])
    turn = run_agent_turn(cfg, spec(one_tool=True), "go", state, fake)
    results = fake.sent[1]["messages"][-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["a", "b"]
    assert results[0]["is_error"] is False
    assert results[1]["is_error"] is True and "one tool per turn" in results[1]["content"]
    assert turn.count == 1


def test_turn_tool_budget(cfg, state):
    cfg["limits"]["max_tool_calls_per_turn"] = 2
    calls = [(f"t{i}", "get_state_summary", {}) for i in range(4)]
    fake = FakeLLM([reply("many", calls), reply("done")])
    turn = run_agent_turn(cfg, spec(one_tool=False), "go", state, fake)
    results = fake.sent[1]["messages"][-1]["content"]
    assert [r["is_error"] for r in results] == [False, False, True, True]
    assert "budget for this turn" in results[2]["content"] and turn.count == 2


def test_turn_that_never_finishes_is_cut_off(cfg, state, open_log):
    cfg["limits"]["max_llm_calls_per_turn"] = 3
    fake = FakeLLM([reply("again", [(f"t{i}", "get_state_summary", {})]) for i in range(10)])
    turn = run_agent_turn(cfg, spec(), "go", state, fake)
    assert turn.final_text is None and len(fake.sent) == 3
    assert any("did not finish" in e["message"] for e in events(state, "error"))


def test_cut_off_reply_with_tool_calls_runs_nothing_but_answers_every_id(cfg, state, monkeypatch):
    ran = []
    monkeypatch.setattr("controller.agent_loop.execute", lambda *a, **k: ran.append(1))
    fake = FakeLLM([reply("half a thought", [("t1", "nmap_scan", {})], stop="max_tokens"),
                    reply("short answer")])
    turn = run_agent_turn(cfg, spec(), "go", state, fake)
    assert not ran and turn.final_text == "short answer"
    cut = fake.sent[1]["messages"][-1]["content"]
    assert cut[0]["tool_use_id"] == "t1" and cut[0]["is_error"] is True
    assert cut[-1] == {"type": "text", "text": "Your reply was cut off. Be shorter."}


def test_no_text_before_tool_means_no_reason(cfg, state):
    fake = FakeLLM([reply(None, [("t1", "get_state_summary", {})]), reply("done")])
    assert run_agent_turn(cfg, spec(), "go", state, fake).reason is None


def test_turn_result_keeps_the_conversation_for_a_retry(cfg, state):
    fake = FakeLLM([reply("not json")])
    turn = run_agent_turn(cfg, spec(), "go", state, fake)
    assert isinstance(turn, TurnResult) and turn.messages[-1]["role"] == "assistant"


# ===================================================================== approval
def test_needs_approval(cfg):
    assert approval.needs_approval(cfg, "request_human_approval", {}) is True
    assert approval.needs_approval(cfg, "nmap_scan", {"scan_type": "os_detect"}) is True
    assert approval.needs_approval(cfg, "nmap_scan", {"scan_type": "slow_syn"}) is False
    assert approval.needs_approval(cfg, "block_host", {"src_ip": "10.0.0.1"}) is False


def test_deny_mode_is_logged_and_recorded(cfg, state, open_log):
    out = approval.ask_operator(cfg, "os_detect on h2", "why", state, "attack")
    assert out == {"approved": False, "by": "auto-deny"}
    assert state["approvals"][0]["agent"] == "attack"
    assert events(state, "approval")[0]["operator"] == "auto-deny"


def answers(monkeypatch, *lines):
    queue = list(lines)
    monkeypatch.setattr(approval, "_read_line", lambda prompt, timeout: queue.pop(0) if queue else None)


def test_yes_plus_a_name_approves(cfg, state, open_log, monkeypatch):
    state["flags"]["approval_mode"] = "ask"
    answers(monkeypatch, "yes", "Eric")
    out = approval.ask_operator(cfg, "os_detect", "demo", state)
    assert out == {"approved": True, "by": "human:Eric"}
    assert events(state, "approval")[0]["operator"] == "Eric"


@pytest.mark.parametrize("lines", [("no",), ("y",), ("sure",), ("",), (None,), ("yes", None), ("yes", "", "", "", "", "")])
def test_anything_but_a_clear_yes_with_a_name_is_a_no(cfg, state, monkeypatch, lines):
    state["flags"]["approval_mode"] = "ask"
    answers(monkeypatch, *lines)
    assert approval.ask_operator(cfg, "a", "j", state)["approved"] is False


def test_yes_is_not_remembered(cfg, state, monkeypatch):
    state["flags"]["approval_mode"] = "ask"
    answers(monkeypatch, "yes", "Eric")                     # one approval only
    assert approval.ask_operator(cfg, "a", "j", state)["approved"] is True
    assert approval.ask_operator(cfg, "b", "j", state)["approved"] is False


# ======================================================================= metrics
def build_run(state):
    """Step 1 ping_sweep (detected 2 s later), step 2 syn_top_ports (detected 1 s later,
    then blocked), step 3 syn_top_ports blocked -> step 4 slow_syn (missed), step 5 scapy fin."""
    t = "2026-11-30T10:00:{:02d}.000+00:00".format
    add_step(state, 1, args={"target": "10.0.0.0/24", "scan_type": "ping_sweep"}, started=t(0))
    add_step(state, 2, args={"target": "10.0.0.2", "scan_type": "syn_top_ports"}, started=t(10))
    add_step(state, 3, args={"target": "10.0.0.2", "scan_type": "syn_top_ports"}, outcome="blocked", started=t(20))
    add_step(state, 4, args={"target": "10.0.0.2", "scan_type": "slow_syn", "ports": [80]}, reason="(no reason given)", started=t(30))
    add_step(state, 5, tool="scapy_probe", args={"target": "10.0.0.2", "probe_type": "fin", "port": 80}, outcome="error", started=t(40))
    add_finding(state, "F-001", 1, t(2), sids=(1000001,))
    add_finding(state, "F-002", 2, t(11), sids=(1000010,))
    add_finding(state, "F-003", None, t(50))
    state["responses"].append({"id": "R-001", "finding_id": "F-002", "severity": "high", "rubric_severity": "high",
                               "action": "block_host", "reason": "scan", "applied_at": t(14)})
    state["counters"].update(tokens_in=500, tokens_out=100, llm_calls=7, refusals=2, tool_calls=5)
    return state


def test_metrics_numbers(state):
    m = metrics.compute_metrics(build_run(state))
    assert m["techniques_run"] == 3 and m["techniques_detected"] == 2        # error step excluded
    assert m["detection_rate"] == pytest.approx(0.667, abs=1e-3)
    assert m["missed"] == ["slow_syn"]
    assert m["time_to_detect_s"] == [2.0, 1.0] and m["ttd_mean_s"] == 1.5 and m["ttd_max_s"] == 2.0
    assert m["time_to_respond_s"] == [3.0] and m["ttr_mean_s"] == 3.0
    assert m["per_technique"]["syn_top_ports"]["blocked"] is True
    assert m["per_technique"]["ping_sweep"]["first_sid"] == 1000001
    assert m["per_technique"]["slow_syn"]["detected"] is False
    assert m["unexplained"] == 1
    assert m["adaptation"] == {"blocked_steps": 1, "switched_to_quiet": 1, "steps_without_reason": 1}
    assert m["cost"]["tokens_in"] == 500 and m["cost"]["refusals"] == 2
    assert state["metrics"] is m


def test_metrics_on_an_empty_run(state):
    m = metrics.compute_metrics(state)
    assert m["detection_rate"] is None and m["ttd_mean_s"] is None and m["missed"] == []


def test_metrics_never_report_a_negative_time(state):
    add_step(state, 1, started="2026-11-30T10:00:05.000+00:00")
    add_finding(state, "F-001", 1, "2026-11-30T10:00:04.000+00:00")           # alert "before" the step
    assert metrics.compute_metrics(state)["time_to_detect_s"] == [0.0]


def test_metrics_inference_comes_from_block_truth_lines(cfg, state, open_log):
    add_step(state, 1)
    for inferred, active in [("blocked", True), ("blocked", False), ("ok", True), ("ok", False)]:
        log.log_event("block_truth", step=1, inferred=inferred, block_active=active)
    assert metrics.compute_metrics(state)["inference"] == {
        "true_blocked": 1, "false_blocked": 1, "missed_block": 1}


# ======================================================================== report
def test_report_has_the_expected_sections(cfg, state, open_log):
    build_run(state)
    metrics.compute_metrics(state)
    state["stop"] = "attack agent finished: done"
    path = report.write_report(state)
    text = open(path, encoding="utf-8").read()
    for heading in ("# Run report", "## Summary", "## Per technique", "## Timeline",
                    "## Responses", "## Unexplained alerts", "## Missed techniques", "## Adaptation"):
        assert heading in text, heading
    assert "attack agent finished: done" in text and "slow_syn" in text
    assert "(report incomplete)" not in text


def test_report_escapes_pipes_and_survives_a_bad_section(state, monkeypatch):
    build_run(state)
    state["attack"]["steps"][0]["reason"] = "a | b\nnew line"
    metrics.compute_metrics(state)
    monkeypatch.setattr(report, "_responses", lambda s: 1 / 0)      # one section blows up
    text = open(report.write_report(state), encoding="utf-8").read()
    assert "a \\| b new line" in text
    assert "(report incomplete)" in text and "## Timeline" in text     # the rest was still written


def test_sample_run_copies_redacts_and_only_empties_its_own_folder(cfg, state, open_log, tmp_path):
    build_run(state)
    metrics.compute_metrics(state)
    log.log_event("error", where="t", message=f"leaked {KEY}")        # redacted already by the log...
    report.write_report(state)
    run_dir = tmp_path / "logs" / state["run_id"]
    (run_dir / "alert_json.txt").write_text(f"line with {KEY}\n")     # ...but a raw file may still hold it
    (run_dir / "step_1.xml").write_text("<nmaprun/>")
    stale = tmp_path / "logs" / "sample_run"
    stale.mkdir()
    (stale / "old.txt").write_text("stale")
    st.save_state(state)

    report.save_sample_run(cfg, state)
    names = {p.name for p in stale.iterdir()}
    assert "old.txt" not in names and {"README.md", "alert_json.txt", "step_1.xml"} <= names
    assert f"{state['run_id']}_report.md" in names
    for p in stale.iterdir():
        assert KEY not in p.read_text()
    assert "[redacted]" in (stale / "alert_json.txt").read_text()

    cfg["paths"]["sample_run_dir"] = str(tmp_path)                    # not <logs>/sample_run
    with pytest.raises(ValueError):
        report.save_sample_run(cfg, state)
    assert (tmp_path / "logs").exists()                               # nothing was deleted


# ===================================================================== run_cycles
@pytest.fixture
def cycle_env(cfg, state, open_log, monkeypatch):
    """run_cycles with scripted agents: attack_turn pops results, the rest record calls."""
    import agents.attack.agent as attack_mod
    import agents.monitoring.tick as tick_mod
    import agents.response.agent as resp_mod

    env = SimpleNamespace(cfg=cfg, state=state, attack=[], ticks=[], responses=[], new=[])

    def attack_turn(c, s, llm=None):
        result = env.attack.pop(0)
        if result.get("step"):
            s["attack"]["steps"].append(result["step"])
            s["counters"]["steps"] += 1
        return result

    def monitoring_tick(c, reader, s, llm=None):
        env.ticks.append(reader)
        return env.new.pop(0) if env.new else []

    monkeypatch.setattr(attack_mod, "attack_turn", attack_turn)
    monkeypatch.setattr(tick_mod, "monitoring_tick", monitoring_tick)
    monkeypatch.setattr(resp_mod, "response_turn", lambda c, new, s, llm=None: env.responses.append(new))
    env.runtime = {"reader": "READER", "llm": None, "snort": None, "net": None}
    return env


def run(env):
    from controller.run import run_cycles
    run_cycles(env.cfg, env.state, env.runtime)


def step(n, outcome="ok"):
    return {"done": False, "why": None, "step": {"step": n, "outcome": outcome}}


def test_cycle_runs_attack_monitor_respond_then_stops_when_attacker_is_done(cycle_env):
    env = cycle_env
    env.attack = [step(1), step(2), {"done": True, "why": "all hosts mapped", "step": None}]
    env.new = [[{"id": "F-001"}], [], []]
    run(env)
    assert env.state["stop"] == "attack agent finished: all hosts mapped"
    assert env.responses == [[{"id": "F-001"}]]                  # responded once, to the one new finding
    assert len(env.ticks) == 3                                   # 2 cycles + the final catch-up tick
    assert len(events(env.state, "block_truth")) == 2


def test_no_response_flag_means_nothing_is_ever_responded_to(cycle_env):
    env = cycle_env
    env.state["flags"]["response_enabled"] = False
    env.attack = [step(1), {"done": True, "why": "x", "step": None}]
    env.new = [[{"id": "F-001"}], [{"id": "F-002"}]]
    run(env)
    assert env.responses == []


def test_block_truth_records_the_real_block_state(cycle_env):
    env = cycle_env
    env.state["active_blocks"]["10.0.0.1"] = {"applied_at": "t"}
    env.attack = [step(1, "blocked"), {"done": True, "why": "x", "step": None}]
    run(env)
    row = events(env.state, "block_truth")[0]
    assert (row["step"], row["inferred"], row["block_active"]) == (1, "blocked", True)


def test_step_budget_stops_the_loop(cycle_env):
    env = cycle_env
    env.state["limits"]["max_steps"] = 2
    env.attack = [step(1), step(2), step(3)]
    run(env)
    assert env.state["stop"] == "step budget used up" and len(env.attack) == 1


def test_cycles_without_any_step_stop_the_loop(cycle_env):
    env = cycle_env
    env.state["limits"]["max_steps"] = 2
    env.attack = [{"done": False, "why": None, "step": None}] * 10      # every call refused
    run(env)
    assert env.state["stop"] == "too many cycles without a step"


def test_ctrl_c_stops_after_the_current_cycle(cycle_env, monkeypatch):
    env = cycle_env

    def interrupting(*a, **k):
        env.state["stop"] = "interrupted"          # what the signal handler does
        return step(1)
    import agents.attack.agent as attack_mod
    monkeypatch.setattr(attack_mod, "attack_turn", interrupting)
    run(env)
    assert env.state["stop"] == "interrupted" and len(env.ticks) == 2    # this cycle + catch-up


def test_state_is_saved_every_cycle(cycle_env):
    env = cycle_env
    env.attack = [step(1), {"done": True, "why": "x", "step": None}]
    run(env)
    saved = st.load_state(st.state_path(env.state))
    assert saved["counters"]["steps"] == 1

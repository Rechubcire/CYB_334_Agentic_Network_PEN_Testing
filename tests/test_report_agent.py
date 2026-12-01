"""
Tests for the Report Writer (agents/report/agent.py).  No API key needed:
the model is a FakeLLM with a scripted reply.
"""

import json

import pytest

from agents.report import agent as ra
from controller import log, metrics, state as st
from tests.fakes import FakeLLM
from tests.test_controller import KEY, add_finding, add_step, make_cfg, reply

PAGE = "<!DOCTYPE html><html><head><style>body{font-family:sans-serif}</style></head><body><h1>Run report</h1></body></html>"


@pytest.fixture
def cfg(tmp_path):
    return make_cfg(tmp_path)


@pytest.fixture
def run_state(cfg):
    """A small finished run: 2 steps, 2 findings, one high + one low response."""
    state = st.new_state(cfg)
    t = "2026-11-30T10:00:{:02d}.000+00:00".format
    add_step(state, 1, args={"target": "10.0.0.0/24", "scan_type": "ping_sweep"}, started=t(0))
    add_step(state, 2, args={"target": "10.0.0.2", "scan_type": "syn_top_ports"}, started=t(10))
    add_finding(state, "F-001", 1, t(1), sids=(1000001,))
    add_finding(state, "F-002", 2, t(11))
    state["responses"] += [
        {"id": "R-001", "finding_id": "F-001", "severity": "low", "rubric_severity": "low",
         "action": "monitor", "reason": "one sweep", "approved_by": "auto", "applied_at": None},
        {"id": "R-002", "finding_id": "F-002", "severity": "high", "rubric_severity": "medium",
         "action": "block_host", "reason": "port scan", "approved_by": "auto", "applied_at": t(13)},
    ]
    state["stop"] = "attack agent finished: all hosts mapped"
    metrics.compute_metrics(state)
    return state


@pytest.fixture
def open_log(cfg, run_state):
    log.open_log(run_state["run_id"], cfg["paths"]["logs_dir"], secrets=[KEY], echo=False)
    yield
    log.close_log()


# ------------------------------------------------------------ counting in code
def test_severity_counts_and_overall_risk():
    counts = ra.count_severities([{"severity": "high"}, {"severity": "low"},
                                  {"severity": "low"}, {"severity": "extreme"}, {}])
    assert counts == {"high": 1, "medium": 0, "low": 2, "unrated": 2}
    assert ra.overall_risk(counts) == "high"
    assert ra.overall_risk({"low": 1}) == "low"
    assert ra.overall_risk(ra.count_severities([])) == "none"


# --------------------------------------------------------------- the run data
def test_report_data_is_built_from_the_state(run_state):
    data = ra.build_report_data(run_state)
    assert data["overall_risk"] == "high"
    assert [s["technique"] for s in data["steps"]] == ["ping_sweep", "syn_top_ports"]
    assert data["steps"][0]["reason"] == "because"                  # the agent's own words
    assert data["metrics"]["techniques_run"] == 2
    assert data["run"]["stop_reason"].startswith("attack agent finished")
    assert KEY not in json.dumps(data)


def test_fit_drops_oldest_steps_first_and_keeps_responses(run_state):
    for n in range(3, 40):
        add_step(run_state, n, args={"target": "10.0.0.2", "scan_type": "connect_scan", "pad": "x" * 300})
    data = ra.fit_to_size(ra.build_report_data(run_state), 6000)
    assert len(json.dumps(data, default=str)) <= 6000
    assert data["steps"][0]["step"] > 1 and data["steps"][-1]["step"] == 39   # newest kept
    assert len(data["responses"]) == 2                                         # never dropped
    assert data["omitted_oldest"]["steps"] > 0


def test_small_run_is_not_trimmed(run_state):
    assert "omitted_oldest" not in ra.fit_to_size(ra.build_report_data(run_state), 40_000)


# ------------------------------------------------------------- the model's HTML
@pytest.mark.parametrize("text", [
    PAGE,
    f"Here is your report:\n```html\n{PAGE}\n```\nLet me know!",
    f"Sure.\n{PAGE}\nThanks",
])
def test_extract_html_finds_the_document(text):
    assert ra.extract_html(text) == PAGE


@pytest.mark.parametrize("text", [None, "", "I could not write the report.",
                                  "<!DOCTYPE html><html><body>cut off mid-"])
def test_extract_html_rejects_non_documents(text):
    assert ra.extract_html(text) is None


def test_make_safe_removes_scripts_and_puts_the_policy_first():
    evil = ('<!doctype html><html><script>fetch("http://x")</script><head><SCRIPT src="a.js"></SCRIPT>'
            f'</head><body>{KEY}<script>alert(1)</body></html>')
    out = ra.make_safe(evil, [KEY])
    assert "<script" not in out.lower()
    assert out.startswith("<!DOCTYPE html>\n" + ra.CSP_META)
    assert out.lower().count("<!doctype") == 1
    assert KEY not in out and "[redacted]" in out


# ----------------------------------------------------------------- the agent
def test_writes_the_html_report(cfg, run_state, open_log):
    fake = FakeLLM([reply(f"```html\n{PAGE}\n```", tokens=(3000, 1500))])
    path = ra.write_llm_report(cfg, run_state, fake)
    assert path and path.endswith(f"{run_state['run_id']}_report.html")
    html = open(path, encoding="utf-8").read()
    assert ra.CSP_META in html and "<h1>Run report</h1>" in html

    sent = fake.sent[0]
    assert sent["agent"] == "report" and not sent["system"].startswith("TODO")
    assert sent["options"] == {"max_tokens": cfg["report"]["max_output_tokens"],
                               "timeout_s": cfg["report"]["timeout_s"]}
    user = sent["messages"][0]["content"]
    assert '"overall_risk": "high"' in user and "RUN DATA" in user
    assert run_state["counters"]["tokens_out"] == 1500                       # counted like any call
    decision = metrics.read_events(run_state, "decision")[-1]
    assert decision["agent"] == "report" and decision["overall_risk"] == "high"


def test_not_html_means_no_file_and_an_error_line(cfg, run_state, open_log):
    path = ra.write_llm_report(cfg, run_state, FakeLLM([reply("Sorry, I can't do that.")]))
    assert path is None and not ra.report_path(run_state).exists()
    assert "not a complete HTML" in metrics.read_events(run_state, "error")[-1]["message"]


def test_cut_off_reply_is_not_written(cfg, run_state, open_log):
    fake = FakeLLM([reply(PAGE, stop="max_tokens")])
    assert ra.write_llm_report(cfg, run_state, fake) is None
    assert not ra.report_path(run_state).exists()


@pytest.mark.parametrize("stop", ["token budget used up", "LLM API unavailable", "LLM fatal error: bad key"])
def test_skipped_when_the_api_is_gone(cfg, run_state, stop):
    run_state["stop"] = stop
    fake = FakeLLM([])                                   # would raise if it were called
    assert ra.write_llm_report(cfg, run_state, fake) is None and fake.sent == []


def test_computes_metrics_if_missing(cfg, run_state):
    run_state["metrics"] = {}
    ra.write_llm_report(cfg, run_state, FakeLLM([reply(PAGE)]))
    assert run_state["metrics"]["techniques_run"] == 2


def test_cli_flag_reaches_the_config():
    from config.loader import load_config
    from controller.__main__ import build_parser
    assert load_config(build_parser().parse_args(["--dry-run", "--llm-report"]))["flags"]["llm_report"] is True
    # on by default; --no-llm-report turns it off
    assert load_config(build_parser().parse_args(["--dry-run"]))["flags"]["llm_report"] is True
    assert load_config(build_parser().parse_args(["--dry-run", "--no-llm-report"]))["flags"]["llm_report"] is False

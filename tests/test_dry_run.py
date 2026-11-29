"""
End-to-end dry run: `python -m controller --dry-run` runs the WHOLE loop
(attack -> monitor -> respond -> metrics -> report) on the fakes in tests/fakes.py,
with no root, no VM, no Snort and no API key.  (Pseudocode §17.1, §17.2 "Full --dry-run")

What is real here: the controller, execute() and its scope checks, the nmap and
scapy wrappers, the XML parser, infer_outcome, the alert reader, findings, the
rubric, metrics and the report.  What is fake: the lab, Snort and the model.
"""

import json
from pathlib import Path

import pytest

from agents.response import flows
from config import loader
from controller import execute
from controller.__main__ import cli
from controller.scope import in_scope


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Run one dry run into a temp logs dir; return (exit code, state, log events, logs dir)."""
    monkeypatch.setitem(loader.SETTINGS["paths"], "logs_dir", str(tmp_path / "logs"))
    monkeypatch.setitem(loader.SETTINGS["paths"], "env_file", str(tmp_path / ".env"))
    for key in loader.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    overrides_before = dict(execute.HANDLER_OVERRIDES)
    ovs_before = flows._ovs

    code = cli(["--dry-run", "--approval", "deny"])

    logs = tmp_path / "logs"
    state = json.loads(next(logs.glob("*_state.json")).read_text())
    events = [json.loads(line) for line in next(logs.glob("*.jsonl")).read_text().splitlines()]
    # the dry run must leave the tool registry and the ovs helper exactly as it found them
    assert execute.HANDLER_OVERRIDES == overrides_before
    assert flows._ovs is ovs_before
    return code, state, events, logs


def of(events, name):
    return [e for e in events if e["event"] == name]


def test_dry_run_completes_a_whole_run(run):
    code, state, events, logs = run
    assert code == 0
    assert state["stop"].startswith("attack agent finished")          # ended by the agent, not a crash/stub
    assert not [e for e in of(events, "error")], of(events, "error")  # nothing failed along the way
    assert events[0]["event"] == "run_start" and events[-1]["event"] == "run_end"
    assert list(logs.glob("*_report.md"))                              # the run report was written


def test_dry_run_every_agent_acted_and_every_step_has_a_reason(run):
    _, state, events, _ = run
    steps = state["attack"]["steps"]
    assert len(steps) == 5
    assert all(s["reason"] and s["reason"] != "(no reason given)" for s in steps)
    assert state["findings"], "no findings: Snort fake -> reader -> findings chain is broken"
    assert state["responses"], "the Response Agent never recorded a decision"
    assert {e["agent"] for e in of(events, "decision")} >= {"attack", "response"}
    assert of(events, "tool_request") and of(events, "tool_result")
    assert state["counters"]["refusals"] == 0


def test_dry_run_detection_and_the_planned_miss(run):
    _, state, _, _ = run
    m = state["metrics"]
    assert m["techniques_run"] == 5
    per = m["per_technique"]
    assert per["syn_top_ports"]["detected"] is True and per["ping_sweep"]["detected"] is True
    assert per["slow_syn"]["detected"] is False                        # the planned miss
    assert "slow_syn" in m["missed"]


def test_dry_run_block_makes_later_steps_come_back_blocked(run):
    _, state, events, _ = run
    outcomes = [s["outcome"] for s in state["attack"]["steps"]]
    # steps 1-2 run before the block; the Response Agent blocks after step 2
    assert outcomes[:2] == ["ok", "ok"]
    assert outcomes[2:] == ["blocked"] * 3
    block = next(r for r in state["responses"] if r["action"] == "block_host")
    assert block["applied_at"]
    # ground truth agrees with what the attack tools inferred
    truth = of(events, "block_truth")
    assert [t["block_active"] for t in truth] == [False, False, True, True, True]
    assert [t["inferred"] for t in truth] == outcomes
    assert state["metrics"]["inference"]["false_blocked"] == 0


def test_dry_run_cleans_up_after_itself(run):
    _, state, events, _ = run
    assert state["active_blocks"] == {}                                # the drop flow was removed
    cleanup = next(e for e in of(events, "cleanup") if e["agent"] == "response")
    assert cleanup["flows_removed"] == ["10.0.0.1"]
    assert of(events, "snort_down") and of(events, "lab_down")         # fakes went through stop_snort / stop_lab


def test_dry_run_stays_inside_the_lab(run):
    """Every address the run ever wrote down is inside 10.0.0.0/24."""
    _, state, events, logs = run
    scope_state = {"scope": state["scope"]}
    for step in state["attack"]["steps"]:
        assert in_scope(step["args"]["target"].split("/")[0], scope_state)
    for finding in state["findings"]:
        assert in_scope(finding["src"], scope_state) and in_scope(finding["dst"], scope_state)
    assert set(state["active_blocks"]) <= {state["scope"]["attacker"]}


def test_dry_run_with_response_disabled_never_blocks(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(loader.SETTINGS["paths"], "logs_dir", str(tmp_path / "logs"))
    monkeypatch.setitem(loader.SETTINGS["paths"], "env_file", str(tmp_path / ".env"))
    for key in loader.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    assert cli(["--dry-run", "--approval", "deny", "--no-response"]) == 0
    state = json.loads(next((tmp_path / "logs").glob("*_state.json")).read_text())
    assert state["responses"] == []
    # nothing was blocked, so the scripted attacker was never cut off
    assert all(s["outcome"] == "ok" for s in state["attack"]["steps"])

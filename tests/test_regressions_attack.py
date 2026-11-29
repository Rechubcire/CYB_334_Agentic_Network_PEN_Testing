"""
Regression tests for two Attack Agent bugs (written before the fixes).

  1. A reply with text but no tool call used to end the whole run.
  2. One attack turn could run up to 3 scans (the per-turn budget, not one step).
"""

from agents.attack import agent as attack_agent
from controller.run import run_cycles
from tests.fakes import FakeLLM
from tests.test_attack import fake_nmap, scan_call
from tests.test_controller import cfg, reply, state  # noqa: F401  fixtures

NO_TOOL_WARNING = "Your last reply had no tool call. Call exactly one tool, or reply DONE with a summary."


# ------------------------------------------------- bug 1: tool-less reply
def test_text_only_reply_does_not_end_the_run(cfg, state):
    fake = FakeLLM([reply("I will now run a SYN scan of 10.0.0.2.")])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert result == {"done": False, "why": None, "step": None}
    assert state["warnings"] == [NO_TOOL_WARNING]


def test_done_in_any_case_still_ends_the_run(cfg, state):
    result = attack_agent.attack_turn(cfg, state, FakeLLM([reply("done - nothing left to check")]))
    assert result["done"] is True and result["why"] == "nothing left to check"


def test_three_tool_less_turns_in_a_row_end_the_run(cfg, state):
    outcomes = [attack_agent.attack_turn(cfg, state, FakeLLM([reply("thinking...")])) for _ in range(3)]
    assert [o["done"] for o in outcomes] == [False, False, True]
    assert outcomes[-1]["why"] == "stopped: no tool calls"


def test_a_tool_call_resets_the_tool_less_count(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    for _ in range(2):
        attack_agent.attack_turn(cfg, state, FakeLLM([reply("hmm")]))
    attack_agent.attack_turn(cfg, state, FakeLLM([reply("scan", [scan_call("t1")]), reply("ok")]))
    again = attack_agent.attack_turn(cfg, state, FakeLLM([reply("hmm")]))
    assert again["done"] is False          # the count restarted at 0 after the tool ran


def test_run_cycles_survives_a_chatty_reply(cfg, state):
    """The loop keeps going after a tool-less reply; the cycle guard bounds it."""
    state["limits"]["max_steps"] = 4
    fake = FakeLLM([reply("I will scan h2 next.")] * 8)
    runtime = {"llm": fake, "reader": None}
    import controller.run as run_mod
    run_mod_sleep = run_mod._flush_wait
    run_mod._flush_wait = lambda cfg: None
    try:
        run_cycles(cfg, state, runtime)
    finally:
        run_mod._flush_wait = run_mod_sleep
    # stopped by the "3 in a row" rule, not by the very first chatty reply
    assert state["stop"] == "attack agent finished: stopped: no tool calls"
    assert len(fake.sent) == 3


# ------------------------------------------------- bug 2: one step per turn
def test_one_attack_turn_runs_at_most_one_step(cfg, state, monkeypatch):
    state["limits"]["max_steps"] = 1
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    fake = FakeLLM([
        reply("sweep", [("t1", "nmap_scan", {"target": "10.0.0.0/24", "scan_type": "ping_sweep"})]),
        reply("syn h2", [("t2", "nmap_scan", {"target": "10.0.0.2", "scan_type": "syn_top_ports"})]),
        reply("syn h3", [("t3", "nmap_scan", {"target": "10.0.0.3", "scan_type": "syn_top_ports"})]),
        reply("done for now"),
    ])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert state["counters"]["steps"] == 1 and len(state["attack"]["steps"]) == 1
    assert result["step"]["step"] == 1
    # the second request was answered with an error, never run
    later = fake.sent[2]["messages"][-1]["content"][0]
    assert later["tool_use_id"] == "t2" and later["is_error"] is True
    assert "one step per turn" in later["content"]


def test_read_only_state_summary_does_not_use_up_the_step(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    fake = FakeLLM([reply("look first", [("t1", "get_state_summary", {})]),
                    reply("now scan", [scan_call("t2")]),
                    reply("ok")])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert result["step"] is not None and state["counters"]["steps"] == 1

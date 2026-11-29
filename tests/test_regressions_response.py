"""
Regression tests for the Response Agent's reply parsing (agents/response/agent.py).  (Owner: R3)

Bug: TASK_TEXT asked for "a JSON list" at the end, but prompt.txt asked for ONLY
the list.  parse_decisions() accepted only bare JSON (or a reply that was entirely
one code fence), so a reply such as "F-001 is a scan.\\n[...]" was rejected and
cost an extra model call.  These tests pin the tolerant parsing and the single
model call that a prose-then-JSON reply should now take.
"""

from agents.response import agent as ra
from controller import state as st
from tests.fakes import FakeLLM
from tests.test_controller import make_cfg, reply

FINDINGS = [{"id": "F-001", "src": "10.0.0.1", "dst": "10.0.0.2"},
            {"id": "F-002", "src": "10.0.0.1", "dst": "10.0.0.3"}]

ONE_ENTRY = ('[{"finding_id": "F-001", "severity": "low", "action": "monitor", '
             '"reason": "One ICMP alert from 10.0.0.1."}]')


def test_prose_then_json_array_parses():
    text = "F-001 is a scan to one host.\n" + ONE_ENTRY
    kept = ra.parse_decisions(text, FINDINGS)
    assert kept is not None and [d["finding_id"] for d in kept] == ["F-001"]
    assert kept[0]["action"] == "monitor" and kept[0]["severity"] == "low"


def test_json_then_chatter_parses():
    text = ONE_ENTRY + "\nLet me know!"
    kept = ra.parse_decisions(text, FINDINGS)
    assert kept is not None and [d["finding_id"] for d in kept] == ["F-001"]


def test_array_inside_code_fence_after_prose_parses():
    text = "Rated both findings.\n```json\n" + ONE_ENTRY + "\n```"
    kept = ra.parse_decisions(text, FINDINGS)
    assert kept is not None and [d["finding_id"] for d in kept] == ["F-001"]


def test_bracketed_text_inside_reason_does_not_hide_the_list():
    """A reason that mentions sids as [1, 2] must not be picked over the real list."""
    text = ('[{"finding_id": "F-001", "severity": "low", "action": "monitor", '
            '"reason": "sids [1, 2] from 10.0.0.1"}]')
    kept = ra.parse_decisions("Summary follows.\n" + text, FINDINGS)
    assert kept is not None and [d["finding_id"] for d in kept] == ["F-001"]


def test_no_array_returns_none():
    assert ra.parse_decisions("I will block the scanner.", FINDINGS) is None
    assert ra.parse_decisions('{"finding_id": "F-001"} and that is all', FINDINGS) is None
    assert ra.parse_decisions("", FINDINGS) is None


def test_prose_then_json_needs_no_retry(tmp_path, monkeypatch):
    """End to end: a prose-then-JSON reply is accepted on the first call (no RETRY_TEXT call)."""
    monkeypatch.setattr(ra, "rubric_severity", lambda finding, state, cfg=None: "low")
    cfg = make_cfg(tmp_path)
    state = st.new_state(cfg)
    llm = FakeLLM([reply(text="F-001 is a scan to one host.\n" + ONE_ENTRY)])
    ra.response_turn(cfg, FINDINGS[:1], state, llm)
    assert len(llm.sent) == 1                       # no extra model call
    assert state["responses"][0]["action"] == "monitor"


def test_task_text_asks_for_only_the_json_list():
    assert "ONLY the JSON list" in ra.TASK_TEXT
    assert "End with a JSON list" not in ra.TASK_TEXT
    assert "Use block_host only for lab sources, never a target" in ra.TASK_TEXT


def test_snort_gids_is_a_finding_field_shown_to_the_model():
    assert "snort_gids" in ra.FINDING_FIELDS

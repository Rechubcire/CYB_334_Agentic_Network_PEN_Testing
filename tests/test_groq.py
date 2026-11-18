"""
Groq support: the format translation in controller/llm.py, the client call,
rate-limit handling, and how .env / --provider pick the provider.

No network and no groq package needed: a fake `groq` module stands in for the SDK.
"""

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from config import loader
from controller import llm, log
from controller import state as st
from controller.agent_loop import AgentSpec, run_agent_turn
from tests.test_controller import KEY, make_cfg

GROQ_KEY = "gsk_TESTKEY_0123456789abcdef"


# ------------------------------------------------------------------ fake SDK
class FakeGroqModule:
    """Same error-class names as the real groq SDK."""
    class APIStatusError(Exception):
        def __init__(self, message="", headers=None):
            super().__init__(message)
            self.response = SimpleNamespace(headers=headers or {})
    class RateLimitError(APIStatusError): ...
    class InternalServerError(APIStatusError): ...
    class AuthenticationError(APIStatusError): ...
    class PermissionDeniedError(APIStatusError): ...
    class BadRequestError(APIStatusError): ...
    class NotFoundError(APIStatusError): ...
    class UnprocessableEntityError(APIStatusError): ...
    class APIConnectionError(Exception): ...
    class APITimeoutError(APIConnectionError): ...

    replies: list = []          # what the next create() calls return / raise
    calls: list = []            # the kwargs each create() received
    made: list = []             # constructor kwargs

    class Groq:
        def __init__(self, **kwargs):
            FakeGroqModule.made.append(kwargs)
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        @staticmethod
        def _create(**kwargs):
            FakeGroqModule.calls.append(kwargs)
            nxt = FakeGroqModule.replies.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt


def completion(content=None, tool_calls=(), finish="stop", tokens=(100, 20), model="openai/gpt-oss-20b"):
    """An OpenAI-style chat completion like the groq SDK returns."""
    calls = [SimpleNamespace(id=cid, type="function",
                             function=SimpleNamespace(name=name, arguments=args))
             for cid, name, args in tool_calls]
    message = SimpleNamespace(role="assistant", content=content, tool_calls=calls or None)
    return SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason=finish)],
                           usage=SimpleNamespace(prompt_tokens=tokens[0], completion_tokens=tokens[1]),
                           model=model)


@pytest.fixture
def groq_cfg(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "groq", FakeGroqModule)
    monkeypatch.setattr(llm, "_clients", {})
    monkeypatch.setattr(llm.time, "sleep", lambda s: FakeGroqModule.slept.append(s))
    FakeGroqModule.replies, FakeGroqModule.calls, FakeGroqModule.made = [], [], []
    FakeGroqModule.slept = []
    cfg = make_cfg(tmp_path)
    cfg["flags"].update(provider="groq", model="openai/gpt-oss-20b")
    cfg["secrets"]["groq_api_key"] = GROQ_KEY
    return cfg


@pytest.fixture
def state(groq_cfg):
    return st.new_state(groq_cfg)


# ============================================================ request translation
def test_tools_become_functions():
    tools = [{"name": "nmap_scan", "description": "d", "input_schema": {"type": "object", "properties": {"a": {}}}},
             {"name": "get_state_summary", "description": "s", "input_schema": {"type": "object", "properties": {}}}]
    out = llm.to_openai_tools(tools)
    assert out[0] == {"type": "function", "function": {"name": "nmap_scan", "description": "d",
                                                       "parameters": {"type": "object", "properties": {"a": {}}}}}
    assert out[1]["function"]["parameters"] == {"type": "object", "properties": {}}


def test_a_whole_tool_conversation_translates():
    messages = [
        {"role": "user", "content": "Pick a step.\n\nSTATE:\n{}"},
        {"role": "assistant", "content": [
            SimpleNamespace(type="text", text="Hosts are up, scanning h2."),
            SimpleNamespace(type="tool_use", id="call_1", name="nmap_scan",
                            input={"target": "10.0.0.2", "scan_type": "syn_top_ports"})]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_1", "content": '{"hosts": 1}', "is_error": False}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "call_2", "name": "nmap_scan", "input": {"target": "8.8.8.8"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_2", "content": '{"error": "refused"}', "is_error": True},
            {"type": "text", "text": "Your reply was cut off. Be shorter."}]},
    ]
    out = llm.to_openai_messages("SYSTEM", messages)
    assert out[0] == {"role": "system", "content": "SYSTEM"}
    assert out[1]["role"] == "user" and out[1]["content"].startswith("Pick a step.")
    first = out[2]
    assert first["content"] == "Hosts are up, scanning h2."
    assert first["tool_calls"][0]["id"] == "call_1"
    assert json.loads(first["tool_calls"][0]["function"]["arguments"])["scan_type"] == "syn_top_ports"
    assert out[3] == {"role": "tool", "tool_call_id": "call_1", "content": '{"hosts": 1}'}
    assert "content" not in out[4] and out[4]["tool_calls"][0]["id"] == "call_2"   # no empty text
    assert out[5]["role"] == "tool" and out[5]["content"].startswith("ERROR: ")
    assert out[6] == {"role": "user", "content": "Your reply was cut off. Be shorter."}  # after the tool msg


def test_no_system_message_when_the_prompt_is_empty():
    assert llm.to_openai_messages("", [{"role": "user", "content": "hi"}]) == [{"role": "user", "content": "hi"}]


# =========================================================== response translation
def test_reply_with_reason_and_tool_call():
    out = llm.from_openai_response(completion(
        "The sweep found h2, so I'll scan it.",
        [("call_9", "nmap_scan", '{"target": "10.0.0.2", "scan_type": "syn_top_ports"}')],
        finish="tool_calls"))
    assert [b.type for b in out.content] == ["text", "tool_use"]        # reason first
    assert out.content[1].input == {"target": "10.0.0.2", "scan_type": "syn_top_ports"}
    assert out.content[1].id == "call_9" and out.stop_reason == "tool_use"
    assert (out.usage.input_tokens, out.usage.output_tokens) == (100, 20)


@pytest.mark.parametrize("finish,stop", [("stop", "end_turn"), ("length", "max_tokens"), ("tool_calls", "tool_use")])
def test_finish_reasons_map(finish, stop):
    assert llm.from_openai_response(completion("x", finish=finish)).stop_reason == stop


@pytest.mark.parametrize("raw", ["{not json", "[1, 2]", "null"])
def test_broken_tool_arguments_are_passed_on_not_crashed(raw):
    block = llm.from_openai_response(completion(None, [("c", "nmap_scan", raw)])).content[0]
    assert block.type == "tool_use" and block.input == {"_unparsed": raw}


def test_empty_content_and_think_blocks_are_dropped():
    assert llm.from_openai_response(completion(None)).content == []
    out = llm.from_openai_response(completion("<think>hmm</think>Final answer"))
    assert out.content[0].text == "Final answer"


# ===================================================================== sending
def test_send_builds_the_groq_request(groq_cfg, state):
    FakeGroqModule.replies = [completion("ok")]
    tools = [{"name": "t", "description": "d", "input_schema": {"type": "object", "properties": {}}}]
    llm.call_model(groq_cfg, "attack", "SYS", tools, [{"role": "user", "content": "hi"}], state)
    sent = FakeGroqModule.calls[0]
    assert sent["model"] == "openai/gpt-oss-20b"
    assert sent["messages"][0] == {"role": "system", "content": "SYS"}
    assert sent["tools"][0]["type"] == "function" and sent["tool_choice"] == "auto"
    assert sent["max_completion_tokens"] == groq_cfg["llm"]["groq"]["max_output_tokens"]
    assert sent["reasoning_effort"] == "low"                       # gpt-oss only
    made = FakeGroqModule.made[0]
    assert made["api_key"] == GROQ_KEY and made["max_retries"] == 0
    assert state["counters"]["tokens_in"] == 100


def test_reasoning_effort_only_for_gpt_oss(groq_cfg, state):
    groq_cfg["flags"]["model"] = "llama-3.3-70b-versatile"
    FakeGroqModule.replies = [completion("ok")]
    llm.call_model(groq_cfg, "attack", "S", [], [{"role": "user", "content": "hi"}], state)
    assert "reasoning_effort" not in FakeGroqModule.calls[0] and "tools" not in FakeGroqModule.calls[0]


def test_per_call_overrides_reach_groq(groq_cfg, state):
    FakeGroqModule.replies = [completion("ok")]
    llm.call_model(groq_cfg, "report", "S", [], [{"role": "user", "content": "hi"}], state,
                   max_tokens=3500, timeout_s=300)
    assert FakeGroqModule.calls[0]["max_completion_tokens"] == 3500
    assert FakeGroqModule.calls[0]["timeout"] == 300


def test_rate_limit_waits_as_long_as_retry_after_says(groq_cfg, state):
    FakeGroqModule.replies = [FakeGroqModule.RateLimitError("429", {"retry-after": "17"}), completion("ok")]
    llm.call_model(groq_cfg, "attack", "S", [], [{"role": "user", "content": "hi"}], state)
    assert FakeGroqModule.slept == [17.0]


def test_daily_limit_stops_at_once_instead_of_sleeping_for_hours(groq_cfg, state):
    FakeGroqModule.replies = [FakeGroqModule.RateLimitError("429 tokens per day", {"retry-after": "3600"})]
    with pytest.raises(llm.LLMUnavailable, match="retry after 3600"):
        llm.call_model(groq_cfg, "attack", "S", [], [{"role": "user", "content": "hi"}], state)
    assert FakeGroqModule.slept == []


def test_a_broken_tool_call_from_the_model_is_retried(groq_cfg, state):
    FakeGroqModule.replies = [FakeGroqModule.BadRequestError("Error code: 400 - {'code': 'tool_use_failed'}"),
                              completion("ok")]
    llm.call_model(groq_cfg, "attack", "S", [], [{"role": "user", "content": "hi"}], state)
    assert len(FakeGroqModule.calls) == 2


@pytest.mark.parametrize("error", [
    FakeGroqModule.AuthenticationError("invalid api key"),
    FakeGroqModule.BadRequestError("model does not exist"),
    FakeGroqModule.APIStatusError("413 request too large for model ... tokens per minute"),
])
def test_errors_retrying_cannot_fix_are_fatal(groq_cfg, state, error):
    FakeGroqModule.replies = [error]
    with pytest.raises(llm.LLMFatal):
        llm.call_model(groq_cfg, "attack", "S", [], [{"role": "user", "content": "hi"}], state)
    assert len(FakeGroqModule.calls) == 1


def test_the_agent_loop_runs_unchanged_on_groq(groq_cfg, state):
    """One full turn: reason + tool call, our tool_result goes back as a tool message, final text."""
    FakeGroqModule.replies = [
        completion("Nothing known yet, so I'll look at the state.", [("call_a", "get_state_summary", "{}")],
                   finish="tool_calls"),
        completion("DONE"),
    ]
    spec = AgentSpec(name="attack", system_prompt="SYS", tools=[], one_tool_per_reply=True)
    turn = run_agent_turn(groq_cfg, spec, "Pick a step.", state)
    assert turn.reason == "Nothing known yet, so I'll look at the state."
    assert turn.final_text == "DONE" and turn.count == 1
    second = FakeGroqModule.calls[1]["messages"]
    assert second[-2]["tool_calls"][0]["id"] == "call_a"
    assert second[-1]["role"] == "tool" and second[-1]["tool_call_id"] == "call_a"


def test_ping_uses_the_selected_provider(groq_cfg):
    FakeGroqModule.replies = [completion("ready")]
    assert llm.ping(groq_cfg) == "ready"


# ================================================================= .env / --provider
def _args(**kw):
    base = dict(dry_run=False, model="dev", provider=None, max_steps=None, no_response=False,
                approval="deny", label=False, save_sample=False, check_api=False, llm_report=False)
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    monkeypatch.setitem(loader.SETTINGS["paths"], "logs_dir", str(tmp_path / "logs"))
    monkeypatch.setitem(loader.SETTINGS["paths"], "env_file", str(tmp_path / ".env"))
    for key in loader.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / ".env"
    path.write_text(
        "LLM_PROVIDER=groq   # testing\n"
        f"ANTHROPIC_API_KEY={KEY}\nDEV_MODEL=a-dev\nDEMO_MODEL=a-demo\n"
        f"GROQ_API_KEY={GROQ_KEY}\nGROQ_DEV_MODEL=g-dev\nGROQ_DEMO_MODEL=g-demo\n")
    return path


def test_env_picks_groq_and_its_models(env_file):
    cfg = loader.load_config(_args())
    assert cfg["flags"]["provider"] == "groq" and cfg["flags"]["model"] == "g-dev"
    assert loader.load_config(_args(model="demo"))["flags"]["model"] == "g-demo"
    assert set(loader.all_secrets(cfg)) == {KEY, GROQ_KEY}         # both always redacted


def test_command_line_overrides_env(env_file):
    cfg = loader.load_config(_args(provider="anthropic"))
    assert cfg["flags"]["provider"] == "anthropic" and cfg["flags"]["model"] == "a-dev"


def test_missing_groq_key_names_the_right_variable(env_file):
    env_file.write_text("LLM_PROVIDER=groq\nGROQ_DEV_MODEL=g-dev\n")
    with pytest.raises(loader.ConfigError, match="GROQ_API_KEY"):
        loader.load_config(_args())
    env_file.write_text("LLM_PROVIDER=groq\nGROQ_API_KEY=x\n")
    with pytest.raises(loader.ConfigError, match="GROQ_DEV_MODEL"):
        loader.load_config(_args())


def test_unknown_provider_is_a_config_error(env_file):
    env_file.write_text("LLM_PROVIDER=openai\n")
    with pytest.raises(loader.ConfigError, match="LLM_PROVIDER"):
        loader.load_config(_args())


def test_no_provider_set_means_anthropic(env_file):
    env_file.write_text(f"ANTHROPIC_API_KEY={KEY}\nDEV_MODEL=a-dev\n")
    assert loader.load_config(_args())["flags"]["provider"] == "anthropic"


def test_groq_key_never_reaches_the_log(groq_cfg, state):
    log.open_log(state["run_id"], groq_cfg["paths"]["logs_dir"],
                 secrets=loader.all_secrets(groq_cfg), echo=False)
    try:
        log.log_event("error", message=f"oops {GROQ_KEY}")
    finally:
        log.close_log()
    text = (Path(state["run_dir"]).parent / f"{state['run_id']}.jsonl").read_text()
    assert GROQ_KEY not in text and "[redacted]" in text

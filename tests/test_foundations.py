"""Foundations that already work: config, state, decision log, CLI, dry run."""

import argparse
import json
from pathlib import Path

import pytest

from config import loader
from controller import log as dlog
from controller.state import new_state, next_id, save_state, state_path


def _args(**kw):
    base = dict(dry_run=True, model="dev", max_steps=None, no_response=False,
                approval="deny", label=False, save_sample=False, check_api=False)
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.fixture
def tmp_settings(tmp_path, monkeypatch):
    """Point logs/ and .env at a temp dir so tests never touch the repo."""
    monkeypatch.setitem(loader.SETTINGS["paths"], "logs_dir", str(tmp_path / "logs"))
    monkeypatch.setitem(loader.SETTINGS["paths"], "env_file", str(tmp_path / ".env"))
    for key in loader.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    return tmp_path


# ------------------------------------------------------------------ config
def test_dry_run_config_needs_no_key(tmp_settings):
    cfg = loader.load_config(_args())
    assert cfg["flags"]["dry_run"] is True
    assert cfg["lab"]["attacker"] == "10.0.0.1"


def test_config_is_read_only(tmp_settings):
    cfg = loader.load_config(_args())
    with pytest.raises(TypeError):
        cfg["lab"]["attacker"] = "8.8.8.8"


def test_real_run_without_key_fails_fast(tmp_settings):
    (tmp_settings / ".env").write_text("DEV_MODEL=some-model\n")
    with pytest.raises(loader.ConfigError, match="ANTHROPIC_API_KEY"):
        loader.load_config(_args(dry_run=False))


def test_env_file_supplies_model(tmp_settings):
    (tmp_settings / ".env").write_text(
        "ANTHROPIC_API_KEY=sk-test-abcdefgh\nDEV_MODEL=dev-m\nDEMO_MODEL=demo-m\n")
    assert loader.load_config(_args(dry_run=False))["flags"]["model"] == "dev-m"
    assert loader.load_config(_args(dry_run=False, model="demo"))["flags"]["model"] == "demo-m"


def test_target_outside_lab_is_a_config_error(tmp_settings, monkeypatch):
    monkeypatch.setitem(loader.SETTINGS["lab"], "targets", ["10.0.0.2", "192.168.1.5"])
    with pytest.raises(loader.ConfigError, match="outside"):
        loader.load_config(_args())


def test_attacker_cannot_be_target(tmp_settings, monkeypatch):
    monkeypatch.setitem(loader.SETTINGS["lab"], "targets", ["10.0.0.1", "10.0.0.2"])
    with pytest.raises(loader.ConfigError, match="attacker"):
        loader.load_config(_args())


# ------------------------------------------------------------------- state
def test_state_saves_atomically_and_ids_count_up(tmp_settings):
    cfg = loader.load_config(_args())
    state = new_state(cfg)
    assert Path(state["run_dir"]).is_dir()
    assert next_id("F", state["findings"]) == "F-001"
    state["findings"].append({})
    assert next_id("F", state["findings"]) == "F-002"
    path = save_state(state)
    assert json.loads(path.read_text())["run_id"] == state["run_id"]
    assert not path.with_suffix(".json.tmp").exists()


def test_two_runs_same_second_get_distinct_ids(tmp_settings):
    cfg = loader.load_config(_args())
    a, b = new_state(cfg), new_state(cfg)
    assert a["run_id"] != b["run_id"]


# --------------------------------------------------------------------- log
def test_log_redacts_api_key_and_never_raises(tmp_path):
    key = "sk-ant-SECRET-1234567890"
    dlog.open_log("r1", tmp_path, secrets=[key], echo=False)
    dlog.log_event("llm_call", "attack", note=f"header x-api-key: {key}", nested={"k": [key]})
    dlog.log_event("made_up_event")           # unknown events are still written, flagged
    path = dlog.current_log_path()
    dlog.close_log()
    lines = [json.loads(l) for l in path.read_text().splitlines()]
    assert key not in path.read_text()
    assert lines[0]["nested"]["k"] == ["[redacted]"]
    assert lines[1].get("unknown_event") is True
    assert {"time", "run_id", "agent", "event"} <= set(lines[0])


def test_log_event_without_open_log_is_noop():
    dlog.close_log()
    dlog.log_event("error", message="nobody listening")   # must not raise


# ----------------------------------------------------------------- dry run
def test_dry_run_ends_cleanly_and_writes_state_and_log(tmp_settings, capsys):
    from controller.__main__ import cli
    code = cli(["--dry-run", "--approval", "deny"])
    assert code == 0
    logs = tmp_settings / "logs"
    states = list(logs.glob("*_state.json"))
    jsonl = list(logs.glob("*.jsonl"))
    assert len(states) == 1 and len(jsonl) == 1
    state = json.loads(states[0].read_text())
    assert state["stop"]                       # a stop reason is always recorded
    events = [json.loads(l)["event"] for l in jsonl[0].read_text().splitlines()]
    assert events[0] == "run_start" and events[-1] == "run_end"

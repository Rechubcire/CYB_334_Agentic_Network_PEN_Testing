"""
tests/fakes.py — FakeLLM, FakeLab, FakeSnort: run the whole loop with no root,
no VM and no API key.  (Owners: everyone · Pseudocode §17.1)

`python -m controller --dry-run` calls build_dry_run_runtime(), which wires
these in place of the real lab, tools and model.
"""

from __future__ import annotations

from typing import Any, Mapping


class FakeLLM:
    """Holds a scripted list of replies (text, tool_use blocks, or both).
    call_model(...) returns the next one and records what it was sent, so tests
    can assert on the messages.  Replies should look like the SDK's response
    objects (.content blocks with .type 'text' / 'tool_use', .stop_reason,
    .usage.input_tokens / .output_tokens) — SimpleNamespace is enough."""

    def __init__(self, replies: list):
        self.replies = list(replies)
        self.sent: list[dict] = []

    def call_model(self, cfg: Any, agent: str, system_prompt: str, tools: list,
                   messages: list, state: dict, **options: Any):
        """Same signature as controller.llm.call_model (options = max_tokens,
        timeout_s).  Returns the next scripted reply, records what it was sent,
        and keeps the state's counters the way the real client would."""
        # snapshot: the loop keeps appending to `messages` after this call returns
        self.sent.append({"agent": agent, "system": system_prompt, "messages": list(messages),
                          "options": options})
        if not self.replies:
            raise AssertionError("FakeLLM ran out of scripted replies")
        reply = self.replies.pop(0)
        usage = getattr(reply, "usage", None)
        state["counters"]["llm_calls"] += 1
        state["counters"]["tokens_in"] += int(getattr(usage, "input_tokens", 0) or 0)
        state["counters"]["tokens_out"] += int(getattr(usage, "output_tokens", 0) or 0)
        return reply


class FakeLab:
    """hosts = {10.0.0.2: open [80], 10.0.0.3: open [22, 8080]}; blocked = False.
    nmap_scan(cfg, args, state) writes a canned XML: real ports if not blocked,
    every port filtered if blocked. block_host / unblock_host flip `blocked`."""

    def __init__(self, cfg: Mapping[str, Any]):
        self.cfg = cfg
        self.blocked = False

    def nmap_scan(self, cfg, args, state):
        raise NotImplementedError("TODO: FakeLab.nmap_scan — Pseudocode §17.1")

    def block_host(self, cfg, args, state):
        raise NotImplementedError("TODO: FakeLab.block_host — Pseudocode §17.1")

    def unblock_host(self, cfg, args, state):
        raise NotImplementedError("TODO: FakeLab.unblock_host — Pseudocode §17.1")


class FakeSnort:
    """Appends canned alert_json lines for each scan type
    (e.g. syn_top_ports -> a port_scan sid; slow_syn -> nothing, to fake a miss)."""

    def __init__(self, alert_path: str):
        self.alert_path = alert_path

    def on_step(self, scan_type: str, src: str, dst: str) -> None:
        raise NotImplementedError("TODO: FakeSnort.on_step — Pseudocode §17.1")


def build_dry_run_runtime(cfg: Mapping[str, Any], state: dict, runtime: dict) -> None:
    """Fill runtime like controller.run.start_runtime does for a real run:
    runtime["net"] = FakeLab(cfg); runtime["snort"] = FakeSnort(<run_dir>/alert_json.txt);
    runtime["reader"] = AlertReader.for_run(cfg, run_dir); runtime["llm"] = FakeLLM(script)
    and point controller.execute.HANDLER_OVERRIDES at the fake handlers."""
    raise NotImplementedError("dry-run fakes (tests/fakes.py, Pseudocode §17.1)")

"""
Tests for the Attack Agent (R2): XML parsing, the nmap / Scapy wrappers,
"blocked" inference, and attack_turn with a scripted FakeLLM.

Nothing here needs root, Mininet, nmap or an API key: the step that runs a
process inside h1 (_run_nmap / _run_helper) is swapped for a fake that writes
one of the saved XML samples, so everything else runs for real.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from agents.attack import agent as attack_agent
from agents.attack import nmap_wrapper as nw
from agents.attack import scapy_wrapper as sw
from agents.attack.nmap_xml import NmapParseError, merge_hosts, parse_nmap_xml
from controller import execute as ex
from tests.fakes import FakeLLM
from tests.test_controller import cfg, events, open_log, reply, state  # noqa: F401  fixtures

SAMPLES = Path(__file__).parent / "samples"

DOWN_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -n -sS -p 80 10.0.0.2">
  <runstats><finished time="1" elapsed="3.0" exit="success"/>
  <hosts up="0" down="1" total="1"/></runstats>
</nmaprun>"""

TOP_PORTS_ALL_FILTERED_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -n -sS --top-ports 100 10.0.0.3">
  <host><status state="up" reason="arp-response"/>
    <address addr="10.0.0.3" addrtype="ipv4"/>
    <ports><extraports state="filtered" count="100"/></ports></host>
  <runstats><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"""

SWEEP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -n -sn 10.0.0.0/24">
  <host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/></host>
  <host><status state="up"/><address addr="10.0.0.3" addrtype="ipv4"/></host>
  <runstats><hosts up="2" down="254" total="256"/></runstats>
</nmaprun>"""


def known(state, ip="10.0.0.2", ports=((80, "http", None),)):
    state["attack"]["known_hosts"].append(
        {"ip": ip, "open_ports": [{"port": p, "service": s, "version": v} for p, s, v in ports]})


def fake_nmap(monkeypatch, xml_text=None, sample=None, timeout=False, code=0):
    """Make _run_nmap write `xml_text` (or copy `sample`) where -oX points."""
    calls = []

    def run(cfg, argv, timeout_s):
        calls.append(argv)
        if timeout:
            raise subprocess.TimeoutExpired(argv, timeout_s)
        out = Path(argv[argv.index("-oX") + 1])
        if sample:
            shutil.copy(SAMPLES / sample, out)
        elif xml_text is not None:
            out.write_text(xml_text)
        return code, "nmap output"
    monkeypatch.setattr(nw, "_run_nmap", run)
    return calls


# ===================================================================== parser
def test_parser_records_down_host_from_runstats(tmp_path):
    f = tmp_path / "x.xml"
    f.write_text(DOWN_XML)
    assert parse_nmap_xml(str(f), target="10.0.0.2") == [
        {"ip": "10.0.0.2", "status": "down", "ports": [], "extraports": {}}]


def test_parser_keeps_extraports_counts(tmp_path):
    f = tmp_path / "x.xml"
    f.write_text(TOP_PORTS_ALL_FILTERED_XML)
    host = parse_nmap_xml(str(f), target="10.0.0.3")[0]
    assert host["ports"] == [] and host["extraports"] == {"filtered": 100}


def test_parser_rejects_garbage_and_missing_files(tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text("not xml at all")
    with pytest.raises(NmapParseError):
        parse_nmap_xml(str(bad))
    with pytest.raises(NmapParseError):
        parse_nmap_xml(str(tmp_path / "missing.xml"))


def test_merge_adds_up_hosts_only_and_updates_versions():
    known_hosts = []
    merge_hosts(known_hosts, [
        {"ip": "10.0.0.3", "status": "up", "ports": [
            {"port": 22, "proto": "tcp", "state": "open", "service": "ssh", "version": None},
            {"port": 23, "proto": "tcp", "state": "closed", "service": "telnet", "version": None}]},
        {"ip": "10.0.0.2", "status": "down", "ports": []}])
    assert known_hosts == [{"ip": "10.0.0.3", "open_ports": [{"port": 22, "service": "ssh", "version": None}]}]
    merge_hosts(known_hosts, [{"ip": "10.0.0.3", "status": "up", "ports": [
        {"port": 22, "proto": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.9p1"}]}])
    assert known_hosts[0]["open_ports"][0]["version"] == "OpenSSH 8.9p1"


# ============================================================== scope checks
@pytest.mark.parametrize("args, ok", [
    ({"target": "10.0.0.2", "scan_type": "syn_top_ports"}, True),
    ({"target": "10.0.0.0/24", "scan_type": "ping_sweep"}, True),
    ({"target": "10.0.0.3", "scan_type": "service_version", "ports": [22, 8080]}, True),
    ({"target": "10.0.0.0/24", "scan_type": "syn_top_ports"}, False),   # subnet only for sweeps
    ({"target": "10.0.0.0/16", "scan_type": "ping_sweep"}, False),
    ({"target": "10.0.0.1", "scan_type": "syn_top_ports"}, False),      # the attacker
    ({"target": "8.8.8.8", "scan_type": "syn_top_ports"}, False),
    ({"target": "10.0.0.2", "scan_type": "nope"}, False),
    ({"target": "10.0.0.2", "scan_type": "syn_top_ports", "ports": [80]}, False),  # takes no ports
    ({"target": "10.0.0.2", "scan_type": "service_version", "ports": [0]}, False),
])
def test_check_nmap_args(cfg, state, args, ok):
    assert (nw.check_nmap_args(cfg, args, state) == "ok") is ok


def test_attacker_refusal_tells_the_model_what_to_do(cfg, state):
    reason = nw.check_nmap_args(cfg, {"target": "10.0.0.1", "scan_type": "syn_top_ports"}, state)
    assert "attacker" in reason and "10.0.0.2" in reason


@pytest.mark.parametrize("args, ok", [
    ({"target": "10.0.0.2", "probe_type": "syn", "port": 80}, True),
    ({"target": "10.0.0.1", "probe_type": "syn", "port": 80}, False),
    ({"target": "10.0.0.2", "probe_type": "rst", "port": 80}, False),
    ({"target": "10.0.0.2", "probe_type": "syn", "port": 70000}, False),
    ({"target": "10.0.0.2", "probe_type": "syn", "port": True}, False),
])
def test_check_probe_args(cfg, state, args, ok):
    assert (sw.check_probe_args(cfg, args, state) == "ok") is ok


def test_argv_has_no_ports_flag_when_none_given(cfg):
    argv = nw.build_nmap_argv(cfg, {"target": "10.0.0.0/24", "scan_type": "ping_sweep"}, "/x.xml")
    assert argv == ["nmap", "-n", "-sn", "--disable-arp-ping", "-oX", "/x.xml", "10.0.0.0/24"]


# ============================================================ infer_outcome
def test_nothing_known_is_ok(state):
    hosts = [{"ip": "10.0.0.2", "status": "down", "ports": [], "extraports": {}}]
    assert nw.infer_outcome({"target": "10.0.0.2", "scan_type": "syn_top_ports"}, hosts, state) == "ok"


def test_known_port_now_filtered_is_blocked(state):
    known(state)
    hosts = parse_nmap_xml(str(SAMPLES / "nmap_h2_filtered.xml"), target="10.0.0.2")
    assert nw.infer_outcome({"target": "10.0.0.2", "scan_type": "syn_top_ports"}, hosts, state) == "blocked"


def test_known_host_now_down_is_blocked(state):
    known(state)
    hosts = [{"ip": "10.0.0.2", "status": "down", "ports": [], "extraports": {}}]
    assert nw.infer_outcome({"target": "10.0.0.2", "scan_type": "slow_syn", "ports": [80]}, hosts, state) == "blocked"


def test_all_top_ports_filtered_in_extraports_is_blocked(state, tmp_path):
    known(state, "10.0.0.3", ((22, "ssh", None), (8080, None, None)))
    f = tmp_path / "x.xml"
    f.write_text(TOP_PORTS_ALL_FILTERED_XML)
    hosts = parse_nmap_xml(str(f), target="10.0.0.3")
    assert nw.infer_outcome({"target": "10.0.0.3", "scan_type": "syn_top_ports"}, hosts, state) == "blocked"


def test_still_open_is_ok_and_closed_is_not_blocked(state):
    known(state)
    hosts = parse_nmap_xml(str(SAMPLES / "nmap_h2_open.xml"), target="10.0.0.2")
    assert nw.infer_outcome({"target": "10.0.0.2", "scan_type": "service_version", "ports": [80]}, hosts, state) == "ok"
    closed = [{"ip": "10.0.0.2", "status": "up", "extraports": {},
               "ports": [{"port": 80, "proto": "tcp", "state": "closed", "service": None, "version": None}]}]
    assert nw.infer_outcome({"target": "10.0.0.2", "scan_type": "connect_scan", "ports": [80]}, closed, state) == "ok"


def test_sweep_missing_a_known_host_is_blocked(state):
    known(state, "10.0.0.2")
    known(state, "10.0.0.3", ((22, "ssh", None),))
    only_h2 = [{"ip": "10.0.0.2", "status": "up", "ports": [], "extraports": {}}]
    args = {"target": "10.0.0.0/24", "scan_type": "ping_sweep"}
    assert nw.infer_outcome(args, only_h2, state) == "blocked"
    both = only_h2 + [{"ip": "10.0.0.3", "status": "up", "ports": [], "extraports": {}}]
    assert nw.infer_outcome(args, both, state) == "ok"


def test_inference_never_reads_active_blocks(state):
    """A real block the scan did not see must NOT be reported as blocked."""
    known(state)
    state["active_blocks"]["10.0.0.1"] = {"applied_at": "x", "reason": "r"}
    hosts = parse_nmap_xml(str(SAMPLES / "nmap_h2_open.xml"), target="10.0.0.2")
    assert nw.infer_outcome({"target": "10.0.0.2", "scan_type": "syn_top_ports"}, hosts, state) == "ok"


# ================================================================ nmap handler
def test_nmap_scan_records_a_step_and_merges_hosts(cfg, state, monkeypatch):
    calls = fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    result = nw.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "service_version", "ports": [80]}, state)
    assert not result.is_error and result.data == {"step": 1}
    assert calls[0][:3] == ["nmap", "-n", "-sV"]
    step = state["attack"]["steps"][0]
    assert step["outcome"] == "ok" and step["ended_at"] and step["reason"] is None
    assert result.summary["hosts"][0]["open"] == [{"port": 80, "service": "http", "version": "SimpleHTTPServer 0.6"}]
    assert state["attack"]["known_hosts"][0]["open_ports"][0]["version"] == "SimpleHTTPServer 0.6"
    assert result.raw_file.endswith("step_1.xml")


def test_nmap_scan_then_block_is_seen_as_blocked(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    nw.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "connect_scan", "ports": [80]}, state)
    fake_nmap(monkeypatch, sample="nmap_h2_filtered.xml")
    result = nw.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "connect_scan", "ports": [80]}, state)
    assert result.summary["outcome"] == "blocked" and state["attack"]["steps"][1]["outcome"] == "blocked"
    assert state["attack"]["known_hosts"][0]["open_ports"][0]["port"] == 80   # never deleted


def test_nmap_scan_needs_ports_creates_no_step(cfg, state):
    result = nw.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "slow_syn"}, state)
    assert result.is_error and "needs ports" in result.summary["error"]
    assert state["attack"]["steps"] == [] and "step" not in result.data


def test_nmap_scan_timeout_and_failure_are_error_steps(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, timeout=True)
    r1 = nw.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "syn_top_ports"}, state)
    fake_nmap(monkeypatch, code=1)                      # writes no XML
    r2 = nw.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "syn_top_ports"}, state)
    assert r1.is_error and "timed out" in r1.summary["error"]
    assert r2.is_error and "exit 1" in r2.summary["error"]
    assert [s["outcome"] for s in state["attack"]["steps"]] == ["error", "error"]


def test_nmap_scan_through_execute(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, xml_text=SWEEP_XML)
    result = ex.execute(cfg, "attack", {"id": "t", "tool": "nmap_scan",
                                        "args": {"target": "10.0.0.0/24", "scan_type": "ping_sweep"}}, state)
    assert not result.is_error
    assert [h["ip"] for h in result.summary["hosts"]] == ["10.0.0.2", "10.0.0.3"]
    assert result.summary["hosts_down"] == 0 and state["counters"]["tool_calls"] == 1


# =============================================================== scapy
@pytest.mark.parametrize("probe, flags, meaning", [
    ("syn", "SA", "open"), ("syn", "RA", "closed"), ("syn", None, "filtered"),
    ("fin", "RA", "closed"), ("xmas", None, "open|filtered"), ("null", None, "open|filtered"),
    ("ack", "R", "unfiltered"), ("ack", None, "filtered"),
])
def test_interpret(probe, flags, meaning):
    assert sw.interpret(probe, flags) == meaning


def fake_helper(monkeypatch, reply_flags, code=0):
    calls = []

    def run(argv, timeout_s):
        calls.append(argv)
        return code, json.dumps({"reply": reply_flags}) + "\n"
    monkeypatch.setattr(sw, "_run_helper", run)
    return calls


def test_scapy_probe_open_port(cfg, state, monkeypatch):
    calls = fake_helper(monkeypatch, "SA")
    result = sw.scapy_probe(cfg, {"target": "10.0.0.2", "probe_type": "syn", "port": 80}, state)
    assert result.summary["meaning"] == "open" and result.summary["outcome"] == "ok"
    assert calls[0][-4:] == ["10.0.0.2", "80", "S", "2"]
    assert state["attack"]["steps"][0]["tool"] == "scapy_probe"


def test_scapy_silence_on_known_open_port_is_blocked(cfg, state, monkeypatch):
    known(state)
    fake_helper(monkeypatch, None)
    result = sw.scapy_probe(cfg, {"target": "10.0.0.2", "probe_type": "syn", "port": 80}, state)
    assert result.summary["reply"] == "no reply" and state["attack"]["steps"][0]["outcome"] == "blocked"
    # fin silence is normal for an open port: never "blocked"
    sw.scapy_probe(cfg, {"target": "10.0.0.2", "probe_type": "fin", "port": 80}, state)
    assert state["attack"]["steps"][1]["outcome"] == "ok"


def test_scapy_helper_failure_is_an_error_step(cfg, state, monkeypatch):
    monkeypatch.setattr(sw, "_run_helper", lambda argv, t: (1, "Traceback: no scapy"))
    result = sw.scapy_probe(cfg, {"target": "10.0.0.2", "probe_type": "syn", "port": 80}, state)
    assert result.is_error and state["attack"]["steps"][0]["outcome"] == "error"


def test_helper_refuses_outside_the_lab(capsys):
    from agents.attack import scapy_probe_helper
    assert scapy_probe_helper.main(["8.8.8.8", "53", "S", "2"]) == 2
    assert "refused" in capsys.readouterr().out


# ============================================================== attack_turn
def scan_call(tool_id, target="10.0.0.2", scan_type="service_version", ports=(80,)):
    args = {"target": target, "scan_type": scan_type}
    if ports:
        args["ports"] = list(ports)
    return (tool_id, "nmap_scan", args)


def test_turn_records_the_reason_for_the_step(cfg, state, monkeypatch, open_log):
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    fake = FakeLLM([reply("Nothing is known yet, so I check port 80 on h2.", [scan_call("t1")]),
                    reply("Port 80 runs SimpleHTTPServer.")])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert result["done"] is False and result["step"]["step"] == 1
    assert state["attack"]["steps"][0]["reason"] == "Nothing is known yet, so I check port 80 on h2."
    assert any(e.get("step") == 1 for e in events(state, "decision"))


def test_turn_done_returns_the_summary(cfg, state):
    fake = FakeLLM([reply("DONE: every open port has a version.")])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert result == {"done": True, "why": "every open port has a version."}


def test_turn_with_a_refused_call_counts_but_has_no_step(cfg, state):
    fake = FakeLLM([reply("Scan the attacker.", [scan_call("t1", target="10.0.0.1", scan_type="syn_top_ports", ports=())]),
                    reply("That was refused; I'll pick a target next turn.")])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert result == {"done": False, "why": None, "step": None}
    assert state["counters"]["refusals"] == 1 and state["attack"]["steps"] == []


def test_turn_without_text_gets_the_no_reason_marker(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    fake = FakeLLM([reply(None, [scan_call("t1")]), reply("ok")])
    attack_agent.attack_turn(cfg, state, fake)
    assert state["attack"]["steps"][0]["reason"] == "(no reason given)"


def test_a_second_step_in_one_turn_is_refused(cfg, state, monkeypatch):
    """One attack turn = one step (was: each step in a turn got its own reason)."""
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    fake = FakeLLM([reply("First reason.", [scan_call("t1")]),
                    reply("Second reason.", [scan_call("t2", ports=(8080,))]),
                    reply("done for now")])
    result = attack_agent.attack_turn(cfg, state, fake)
    assert [s["reason"] for s in state["attack"]["steps"]] == ["First reason."]
    assert result["step"]["step"] == 1


def test_repeat_guard_warns_at_three_and_stops_at_four(cfg, state, monkeypatch):
    fake_nmap(monkeypatch, sample="nmap_h2_open.xml")
    outcomes = []
    for i in range(4):
        fake = FakeLLM([reply("Same again.", [scan_call(f"t{i}")]), reply("ok")])
        outcomes.append(attack_agent.attack_turn(cfg, state, fake))
        if i == 2:
            assert state["warnings"] == [attack_agent.REPEAT_WARNING]
    assert [o["done"] for o in outcomes] == [False, False, False, True]
    assert outcomes[-1]["why"] == "stopped: repeating itself"


def test_prompt_and_descriptions_are_filled_in():
    from agents.attack.tools_schema import ATTACK_TOOLS
    assert not attack_agent.PROMPT_FILE.read_text().lstrip().startswith("TODO")
    assert all("TODO" not in t["description"] for t in ATTACK_TOOLS)

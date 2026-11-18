"""Spec tests for modules that are still stubs. Each one SKIPS until its owner
implements the function, then runs for real. `pytest -rs` = the TODO board."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.helpers import pending, scope_state

SAMPLES = Path(__file__).parent / "samples"


# --------------------------------------------------------------- R2: nmap XML
@pending
def test_parse_open_port_with_version():
    from agents.attack.nmap_xml import parse_nmap_xml
    hosts = parse_nmap_xml(str(SAMPLES / "nmap_h2_open.xml"), target="10.0.0.2")
    assert hosts[0]["ip"] == "10.0.0.2" and hosts[0]["status"] == "up"
    port = hosts[0]["ports"][0]
    assert (port["port"], port["state"], port["service"]) == (80, "open", "http")
    assert "SimpleHTTPServer" in port["version"]


@pending
def test_parse_filtered_port():
    from agents.attack.nmap_xml import parse_nmap_xml
    hosts = parse_nmap_xml(str(SAMPLES / "nmap_h2_filtered.xml"), target="10.0.0.2")
    assert hosts[0]["ports"][0]["state"] == "filtered"


@pending
def test_merge_never_deletes_known_ports():
    from agents.attack.nmap_xml import merge_hosts
    known = [{"ip": "10.0.0.2", "open_ports": [{"port": 80, "service": "http", "version": None}]}]
    merge_hosts(known, [{"ip": "10.0.0.2", "status": "up",
                         "ports": [{"port": 80, "proto": "tcp", "state": "filtered",
                                    "service": None, "version": None}]}])
    assert known[0]["open_ports"][0]["port"] == 80


@pending
def test_nmap_argv_owns_the_flags():
    from agents.attack.nmap_wrapper import build_nmap_argv
    from config.settings import SCAN_TYPES
    cfg = {"scan_types": SCAN_TYPES}
    argv = build_nmap_argv(cfg, {"target": "10.0.0.2", "scan_type": "slow_syn", "ports": [80, 22]}, "/tmp/x.xml")
    assert argv[:2] == ["nmap", "-n"] and "-T1" in argv and "-oX" in argv
    assert argv[-1] == "10.0.0.2" and "80,22" in argv


# ---------------------------------------------------------- R1: alert reader
@pending
def test_alert_reader_handles_bad_lines_half_lines_and_out_of_scope(tmp_path):
    from ids.alerts import AlertReader, read_new
    f = tmp_path / "alert_json.txt"
    f.write_bytes((SAMPLES / "alert_json_sample.txt").read_bytes())
    reader = AlertReader(path=f)
    state = scope_state()
    alerts = read_new(reader, state)
    assert [a["sid"] for a in alerts] == [1000001, 1]      # 8.8.8.8 dropped, half line held
    assert reader.malformed == 1
    assert reader.leftover                                  # partial last line kept
    with open(f, "a") as fh:                                # Snort finishes the line
        fh.write('ority" : 3 }\n')
    more = read_new(reader, state)
    assert [a["dst"] for a in more] == ["10.0.0.3"]         # no double counting


@pending
def test_alert_reader_missing_file_and_restart(tmp_path):
    from ids.alerts import AlertReader, read_new
    reader = AlertReader(path=tmp_path / "alert_json.txt")
    assert read_new(reader, scope_state()) == []
    reader.offset = 10_000                                  # file "restarted" shorter
    reader.path.write_text("")
    assert read_new(reader, scope_state()) == [] and reader.offset == 0


# -------------------------------------------------------- R3: response parse
@pending
def test_parse_decisions_strips_fences_and_filters():
    from agents.response.agent import parse_decisions
    text = '```json\n[{"finding_id":"F-001","severity":"high","action":"block_host","reason":"r"},' \
           '{"finding_id":"F-999","severity":"high","action":"block_host","reason":"unknown id"},' \
           '{"finding_id":"F-002","severity":"extreme","action":"nuke","reason":"bad enums"}]\n```'
    kept = parse_decisions(text, [{"id": "F-001"}, {"id": "F-002"}])
    assert [d["finding_id"] for d in kept] == ["F-001"]


@pending
def test_parse_decisions_bad_json_is_none():
    from agents.response.agent import parse_decisions
    assert parse_decisions("I think we should block it.", [{"id": "F-001"}]) is None


# ------------------------------------------------------ R3+R4: approval gate
@pending
def test_deny_mode_never_approves():
    from controller.approval import ask_operator
    state = {"flags": {"approval_mode": "deny"}, "approvals": []}
    cfg = {"approval": {"timeout_s": 1, "intrusive_scan_types": ["os_detect"]}}
    assert ask_operator(cfg, "os_detect on 10.0.0.2", "test", state)["approved"] is False


@pending
def test_os_detect_needs_approval_recon_does_not():
    from controller.approval import needs_approval
    cfg = {"approval": {"intrusive_scan_types": ["os_detect"]}}
    assert needs_approval(cfg, "nmap_scan", {"scan_type": "os_detect"}) is True
    assert needs_approval(cfg, "nmap_scan", {"scan_type": "syn_top_ports"}) is False
    assert needs_approval(cfg, "block_host", {"src_ip": "10.0.0.1"}) is False


# ------------------------------------------------- already implemented (R1)
def test_snort_argv_is_a_list_with_our_rules():
    from config.settings import SETTINGS
    from ids.snort_runner import snort_argv
    argv = snort_argv(SETTINGS, run_dir="/tmp/run")
    assert isinstance(argv, list)
    assert SETTINGS["snort"]["rules"] in argv and "-i" in argv
    assert argv[argv.index("-i") + 1] == "s1-eth1"
    assert snort_argv(SETTINGS, test_only=True)[-1] == "-T"


def test_tool_schemas_match_the_flag_table():
    from agents.attack.tools_schema import NMAP_SCAN
    from config.settings import SCAN_TYPES
    assert NMAP_SCAN["input_schema"]["properties"]["scan_type"]["enum"] == list(SCAN_TYPES)


def test_registry_handlers_point_at_real_functions():
    from controller.execute import REGISTRY, resolve
    for tool in REGISTRY.values():
        assert callable(resolve(tool.handler)), tool.name
        if tool.scope_check:
            assert callable(resolve(tool.scope_check)), tool.name

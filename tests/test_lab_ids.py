"""
Tests for the lab and IDS pieces: ids/local.rules, ids/snort_runner.py,
lab/topology.py, lab/services.py, and the lab fakes in tests/fakes.py.  (Owner: R1)

No root, no VM, no Snort, no Mininet: subprocess and the mininet modules are
replaced by small fakes.  What can ONLY be checked on the VM is listed in the
"live" section at the bottom (skipped here, one line each, so `pytest -rs`
doubles as the VM checklist).
"""

import ipaddress
import json
import re
import signal
import subprocess
import sys
import types
from pathlib import Path

import pytest

from config.settings import PROBE_TYPES, REPO_ROOT, SCAN_TYPES
from controller import state as st
from ids import alerts, snort_runner
from lab import services, topology
from tests import fakes
from tests.test_controller import make_cfg

RULES = Path(REPO_ROOT) / "ids" / "local.rules"
LAB_NET = ipaddress.ip_network("10.0.0.0/24")
NOT_A_SCAN = {"smoke_test", "ping_sweep"}      # rules that are deliberately not in scan_sids


@pytest.fixture
def cfg(tmp_path):
    return make_cfg(tmp_path)


# ---------------------------------------------------------------- rules file
def parse_rules() -> list[dict]:
    """Every rule line in local.rules -> {line, header (split), sid, rev, msg}."""
    rules = []
    for raw in RULES.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        header, _, options = line.partition("(")
        rules.append({
            "line": line, "header": header.split(),
            "sid": int(re.search(r"\bsid:(\d+);", options).group(1)),
            "rev": int(re.search(r"\brev:(\d+);", options).group(1)),
            "msg": re.search(r'msg:"([^"]+)";', options).group(1),
        })
    return rules


def rules_by_technique() -> dict[str, list[dict]]:
    """technique -> its rules.  A block of `# technique: x` comment lines applies to
    the rules that follow it, up to the next block of tags."""
    result: dict[str, list[dict]] = {}
    pending: list[str] = []
    after_rule = False
    for raw in RULES.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        tag = re.match(r"#\s*technique:\s*(\w+)", line)
        if tag:
            if after_rule:                    # a tag after a rule starts a new group
                pending, after_rule = [], False
            pending.append(tag.group(1))
        elif line and not line.startswith("#"):
            sid = int(re.search(r"\bsid:(\d+);", line).group(1))
            for name in pending:
                result.setdefault(name, []).append({"sid": sid, "line": line})
            after_rule = True
    return result


def test_rules_file_is_not_empty_and_rules_are_wellformed():
    rules = parse_rules()
    assert len(rules) >= len(SCAN_TYPES)
    for rule in rules:
        assert rule["line"].startswith("alert "), rule["line"]
        assert rule["line"].endswith(")"), rule["line"]
        assert rule["msg"].startswith("LAB "), rule["msg"]
        assert rule["rev"] >= 1


def test_sids_are_unique_and_in_our_reserved_range():
    sids = [r["sid"] for r in parse_rules()]
    assert len(sids) == len(set(sids)), "duplicate SID"
    assert all(1_000_000 <= sid < 1_000_100 for sid in sids)


def test_every_rule_only_names_lab_addresses():
    """Header = action proto src sport -> dst dport.  Both addresses must be inside 10.0.0.0/24
    (not 'any', not $EXTERNAL_NET): a rule must never match, or be tuned on, outside traffic."""
    for rule in parse_rules():
        _action, _proto, src, _sport, arrow, dst, _dport = rule["header"]
        assert arrow == "->"
        for addr in (src, dst):
            assert ipaddress.ip_network(addr).subnet_of(LAB_NET), rule["line"]


def test_every_scan_type_and_probe_has_a_rule():
    by_technique = rules_by_technique()
    for scan_type in SCAN_TYPES:
        assert by_technique.get(scan_type), f"no rule tagged for scan type {scan_type}"
    for probe in PROBE_TYPES:
        if probe == "syn":      # one SYN is a normal connection: no rule on purpose
            continue
        assert by_technique.get(f"scapy_{probe}"), f"no rule tagged for scapy probe {probe}"


def test_scan_sids_setting_matches_the_rules_file(cfg):
    by_technique = rules_by_technique()
    expected = {rule["sid"] for name, rules in by_technique.items()
                if name not in NOT_A_SCAN for rule in rules}
    assert set(cfg["response"]["scan_sids"]) == expected
    # and the ones we left out really are the ICMP ones
    assert {1000001, 1000002}.isdisjoint(cfg["response"]["scan_sids"])


def test_fake_snort_alerts_match_the_rules_file():
    """FakeSnort must speak the same sids and messages the real rules do."""
    by_sid = {r["sid"]: r["msg"] for r in parse_rules()}
    for technique, alert_rules in fakes.SNORT_ALERTS.items():
        for rule in alert_rules:
            if rule["gid"] == 1:
                assert by_sid.get(rule["sid"]) == rule["msg"], (technique, rule)
    for scan_type in SCAN_TYPES:
        assert scan_type in fakes.SNORT_ALERTS
    assert fakes.SNORT_ALERTS["slow_syn"] == []        # the planned miss


# -------------------------------------------------------------- snort runner
def test_snort_argv_test_and_start(cfg):
    test_argv = snort_runner.snort_argv(cfg, test_only=True)
    assert test_argv[0] == "snort" and test_argv[-1] == "-T"
    assert "-i" not in test_argv                         # a config test never opens an interface
    assert test_argv[test_argv.index("-R") + 1] == cfg["snort"]["rules"]
    run_argv = snort_runner.snort_argv(cfg, run_dir="/tmp/run")
    assert run_argv[run_argv.index("-i") + 1] == "s1-eth1"
    assert run_argv[run_argv.index("-l") + 1] == "/tmp/run"
    assert run_argv[run_argv.index("-A") + 1] == "alert_json"
    assert "-T" not in run_argv
    with pytest.raises(ValueError):
        snort_runner.snort_argv(cfg)


def fake_run(returncode=0, stdout="", stderr="", raises=None, seen=None):
    def run(argv, **kwargs):
        assert isinstance(argv, list) and kwargs.get("shell") is not True
        if seen is not None:
            seen.append((argv, kwargs))
        if raises:
            raise raises
        return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)
    return run


def test_config_test_passes_and_uses_a_30_second_limit(cfg, monkeypatch):
    seen = []
    monkeypatch.setattr(snort_runner.subprocess, "run", fake_run(seen=seen))
    snort_runner.config_test(cfg)
    argv, kwargs = seen[0]
    assert argv == snort_runner.snort_argv(cfg, test_only=True)
    assert kwargs["timeout"] == 30


def test_config_test_failure_carries_the_last_20_lines(cfg, monkeypatch):
    noise = "\n".join(f"line {i}" for i in range(50))
    monkeypatch.setattr(snort_runner.subprocess, "run",
                        fake_run(returncode=1, stdout=noise, stderr="ERROR: bad rule"))
    with pytest.raises(RuntimeError) as err:
        snort_runner.config_test(cfg)
    text = str(err.value)
    assert text.startswith("snort config error:")
    assert "ERROR: bad rule" in text and "line 49" in text and "line 5\n" not in text


@pytest.mark.parametrize("exc", [FileNotFoundError("snort"), subprocess.TimeoutExpired("snort", 30)])
def test_config_test_missing_binary_and_timeout_are_clean_errors(cfg, monkeypatch, exc):
    monkeypatch.setattr(snort_runner.subprocess, "run", fake_run(raises=exc))
    with pytest.raises(RuntimeError, match="snort config error"):
        snort_runner.config_test(cfg)


class FakePopen:
    """Stands in for subprocess.Popen.  `writes` goes to the log file the runner gave
    as stdout (the 'ready' line, or nothing); `exits` ends the process at once."""
    instances: list = []

    def __init__(self, argv, stdin=None, stdout=None, stderr=None, start_new_session=False, **kw):
        assert isinstance(argv, list) and kw.get("shell") is not True
        self.argv, self.pid, self.returncode = argv, 4242, None
        self.signals, self.killed = [], False
        self.ignore_sigint = False
        if self.writes:
            stdout.write(self.writes.encode())
            stdout.flush()
        if self.exits:
            self.returncode = 1
        assert start_new_session is True            # own process group: Ctrl-C must not reach it
        FakePopen.instances.append(self)

    writes = ""
    exits = False

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        self.signals.append(sig)
        if not self.ignore_sigint:
            self.returncode = 0

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired("snort", timeout)
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


@pytest.fixture
def popen(monkeypatch):
    FakePopen.instances = []
    FakePopen.writes, FakePopen.exits = "", False
    monkeypatch.setattr(snort_runner.subprocess, "Popen", FakePopen)
    return FakePopen


@pytest.fixture
def quick(cfg):
    cfg["timeouts"] = dict(cfg["timeouts"], snort_start_s=0.5)
    return cfg


def test_start_snort_returns_once_the_ready_line_appears(quick, popen, tmp_path):
    popen.writes = "++ [0] s1-eth1\nCommencing packet processing\n"
    proc = snort_runner.start_snort(quick, str(tmp_path))
    assert snort_runner.snort_alive(proc)
    # the exact argv, whether or not stdbuf was put in front of it
    expected = snort_runner.snort_argv(quick, run_dir=str(tmp_path))
    assert proc.argv[-len(expected):] == expected
    assert (tmp_path / "snort.log").exists()
    snort_runner.stop_snort(proc)


def test_start_snort_never_ready_raises_and_stops_the_process(quick, popen, tmp_path):
    popen.writes = "loading...\n"
    with pytest.raises(RuntimeError, match="snort did not start"):
        snort_runner.start_snort(quick, str(tmp_path))
    assert popen.instances[0].signals == [signal.SIGINT]       # it was shut down, not left running


def test_start_snort_process_exited_raises(quick, popen, tmp_path):
    popen.exits = True
    with pytest.raises(RuntimeError, match="snort did not start"):
        snort_runner.start_snort(quick, str(tmp_path))


def test_start_snort_missing_binary_raises(quick, tmp_path, monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError("snort")
    monkeypatch.setattr(snort_runner.subprocess, "Popen", boom)
    with pytest.raises(RuntimeError, match="snort did not start"):
        snort_runner.start_snort(quick, str(tmp_path))


def test_stop_snort_sends_sigint_then_kills_if_it_will_not_stop(monkeypatch):
    monkeypatch.setattr(snort_runner, "STOP_WAIT_S", 0)
    polite, stubborn = FakePopen.__new__(FakePopen), FakePopen.__new__(FakePopen)
    for p, ignore in ((polite, False), (stubborn, True)):
        p.returncode, p.signals, p.killed, p.ignore_sigint, p.pid = None, [], False, ignore, 1
    snort_runner.stop_snort(polite)
    snort_runner.stop_snort(stubborn)
    assert polite.signals == [signal.SIGINT] and not polite.killed
    assert stubborn.signals == [signal.SIGINT] and stubborn.killed


def test_stop_snort_on_an_exited_process_is_a_noop(monkeypatch):
    done = FakePopen.__new__(FakePopen)
    done.returncode, done.signals, done.killed = 0, [], False
    snort_runner.stop_snort(done)
    assert done.signals == [] and not done.killed
    assert not snort_runner.snort_alive(done)


# ----------------------------------------------------------------- topology
class FakeTopo:
    """mininet.topo.Topo: records what build() declares."""
    def __init__(self):
        self.switches, self.hosts, self.links = [], {}, []
        self.build()

    def addSwitch(self, name):
        self.switches.append(name)
        return name

    def addHost(self, name, **kw):
        self.hosts[name] = kw
        return name

    def addLink(self, a, b):
        self.links.append((a, b))


def install_fake_mininet(monkeypatch, *, ports_up=True, switch_ports=("s1-eth1", "s1-eth2", "s1-eth3")):
    """Put fake mininet.* modules in sys.modules.  Returns the list of created networks."""
    made: list = []

    class Intf:
        def __init__(self, name):
            self.name = name

        def isUp(self):
            return ports_up

    class Node:
        def __init__(self, name, intfs=()):
            self.name, self._intfs = name, list(intfs)

        def intfList(self):
            return [Intf("lo")] + [Intf(n) for n in self._intfs]

        def connectionsTo(self, other):
            return [(Intf("h1-eth0"), Intf(switch_ports[0]))]

    class FakeMininet:
        def __init__(self, topo, switch, controller, autoSetMacs):
            self.topo, self.switch_cls, self.controller = topo, switch, controller
            self.auto_macs, self.started, self.stopped = autoSetMacs, False, False
            self.nodes = {"s1": Node("s1", switch_ports), "h1": Node("h1"), "h2": Node("h2"), "h3": Node("h3")}
            made.append(self)

        def start(self):
            self.started = True

        def stop(self):
            self.stopped = True

        def get(self, name):
            return self.nodes[name]

    cleanups = []
    modules = {
        "mininet": types.ModuleType("mininet"),
        "mininet.topo": types.SimpleNamespace(Topo=FakeTopo),
        "mininet.net": types.SimpleNamespace(Mininet=FakeMininet),
        "mininet.node": types.SimpleNamespace(OVSBridge=object),
        "mininet.clean": types.SimpleNamespace(cleanup=lambda: cleanups.append(1)),
    }
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
    return made, cleanups


def test_host_ips_and_topology_declaration(cfg):
    assert topology.host_ips(cfg) == {"h1": "10.0.0.1", "h2": "10.0.0.2", "h3": "10.0.0.3"}
    with pytest.MonkeyPatch.context() as mp:
        install_fake_mininet(mp)
        topo = topology.build_topo(cfg)
    assert topo.switches == ["s1"]
    assert list(topo.hosts) == ["h1", "h2", "h3"]
    assert topo.hosts["h1"] == {"ip": "10.0.0.1/24", "defaultRoute": None}     # no default route anywhere
    assert [a for a, _ in topo.links] == ["h1", "h2", "h3"]                    # link order = port order


def test_start_lab_success(cfg, monkeypatch, tmp_path):
    made, cleanups = install_fake_mininet(monkeypatch)
    pings = []
    monkeypatch.setattr(topology, "run_in_host",
                        lambda net, host, argv, timeout: (pings.append((host, argv)) or (0, "")))
    net = topology.start_lab(cfg)
    assert net is made[0] and net.started and not net.stopped
    assert net.controller is None and net.auto_macs is True
    assert len(pings) == 6                               # every ordered pair of the 3 hosts
    assert all(argv[0] == "ping" and isinstance(argv, list) for _, argv in pings)
    assert len(cleanups) == 1                            # leftovers cleaned before the start


def test_start_lab_failed_ping_stops_the_net_and_names_the_pair(cfg, monkeypatch):
    made, cleanups = install_fake_mininet(monkeypatch)
    monkeypatch.setattr(topology, "run_in_host",
                        lambda net, host, argv, timeout: (1, "") if (host, argv[-1]) == ("h1", "10.0.0.3") else (0, ""))
    with pytest.raises(RuntimeError, match=r"lab not healthy.*h1->h3"):
        topology.start_lab(cfg)
    assert made[0].stopped and len(cleanups) == 2        # half-built lab torn down


def test_start_lab_wrong_ids_port_is_an_error(cfg, monkeypatch):
    install_fake_mininet(monkeypatch, switch_ports=("s1-eth2", "s1-eth1", "s1-eth3"))
    monkeypatch.setattr(topology, "run_in_host", lambda *a, **k: (0, ""))
    with pytest.raises(RuntimeError, match="ids_port"):
        topology.start_lab(cfg)


def test_start_lab_ports_that_never_come_up(cfg, monkeypatch):
    install_fake_mininet(monkeypatch, ports_up=False)
    cfg["timeouts"] = dict(cfg["timeouts"], lab_up_s=0.3)
    with pytest.raises(RuntimeError, match="ports still down"):
        topology.start_lab(cfg)


def test_stop_lab_runs_every_step_even_if_one_fails(monkeypatch):
    install_fake_mininet(monkeypatch)
    order = []
    monkeypatch.setattr(services, "stop_services", lambda net: (order.append("services"), 1 / 0))
    net = types.SimpleNamespace(stop=lambda: order.append("net"))
    topology.stop_lab(net)                                # must not raise
    assert order == ["services", "net"]


def test_stop_lab_skips_mininet_cleanup_for_the_fake_lab(cfg, monkeypatch):
    _, cleanups = install_fake_mininet(monkeypatch)
    topology.stop_lab(fakes.FakeLab(cfg))
    assert cleanups == []


def test_run_in_host_refuses_a_shell_string():
    with pytest.raises(TypeError):
        topology.run_in_host(object(), "h1", "nmap -sS 10.0.0.2", 5)


# ----------------------------------------------------------------- services
class FakeProc:
    def __init__(self, stubborn=False):
        self.returncode, self.stubborn, self.terminated, self.killed = None, stubborn, False, False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        if not self.stubborn:
            self.returncode = 0

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired("svc", timeout)

    def kill(self):
        self.killed, self.returncode = True, -9


class FakeServiceNet:
    def __init__(self, stubborn=False):
        self.started, self.stubborn = [], stubborn

    def get(self, host):
        net = self

        class Host:
            def popen(self, argv, **kwargs):
                assert isinstance(argv, list) and kwargs.get("shell") is not True
                proc = FakeProc(net.stubborn)
                net.started.append((host, argv, proc))
                return proc
        return Host()


@pytest.fixture(autouse=True)
def clean_services():
    services._RUNNING.clear()
    yield
    services._RUNNING.clear()


def test_services_table_is_argument_lists_for_h2_and_h3():
    assert {(s["host"], s["port"]) for s in services.SERVICES} == {("h2", 80), ("h3", 22), ("h3", 8080)}
    for svc in services.SERVICES:
        assert isinstance(svc["argv"], list) and all(isinstance(a, str) for a in svc["argv"])
    web = next(s for s in services.SERVICES if s["port"] == 80)
    assert "--directory" in web["argv"]                  # never serve the repo folder


def test_start_services_starts_each_in_its_host_and_runs_the_health_check(cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(services, "run_in_host",
                        lambda net, host, argv, timeout: (calls.append((host, argv)) or (0, "")))
    net = FakeServiceNet()
    table = services.start_services(cfg, net)
    assert [h for h, _, _ in net.started] == ["h2", "h3", "h3"]
    assert all("{webroot}" not in " ".join(argv) for _, argv, _ in net.started)
    assert ("h3", ["mkdir", "-p", "/run/sshd"]) in calls                  # sshd's prep step
    assert [(r["service"], r["ok"]) for r in table] == [("http", True), ("ssh", True), ("listener", True)]
    # the health check ran FROM h1, against the target's IP, as an argument list
    checks = [argv for host, argv in calls if host == "h1"]
    assert checks[0] == ["nc", "-z", "-w", "1", "10.0.0.2", "80"]
    services.stop_services(net)


def test_health_check_names_the_service_that_is_down(cfg, monkeypatch):
    monkeypatch.setattr(services, "HEALTH_TIMEOUT_S", 0)
    monkeypatch.setattr(services, "run_in_host",
                        lambda net, host, argv, timeout: (1, "") if argv[-1] == "22" else (0, ""))
    with pytest.raises(RuntimeError, match=r"service down: ssh \(10\.0\.0\.3:22\)"):
        services.health_check(cfg, object())


def test_health_check_retries_until_the_service_binds(cfg, monkeypatch):
    attempts = {"n": 0}

    def flaky(net, host, argv, timeout):
        attempts["n"] += 1
        return (0, "") if attempts["n"] > 2 else (1, "")
    monkeypatch.setattr(services, "HEALTH_RETRY_S", 0)
    monkeypatch.setattr(services, "run_in_host", flaky)
    assert services._reachable(object(), "10.0.0.2", 80) is True
    assert attempts["n"] == 3


def test_stop_services_terminates_then_kills_what_will_not_stop(monkeypatch):
    monkeypatch.setattr(services, "STOP_WAIT_S", 0)
    polite, stubborn = FakeProc(), FakeProc(stubborn=True)
    services._RUNNING.extend([("a", polite), ("b", stubborn)])
    services.stop_services(object())
    assert polite.terminated and not polite.killed
    assert stubborn.terminated and stubborn.killed
    assert services._RUNNING == []
    services.stop_services(object())                     # second call: nothing left, no error


# --------------------------------------------------------------- the fakes
def test_fake_snort_writes_lines_the_real_alert_reader_understands(cfg, tmp_path):
    snort = fakes.FakeSnort(str(tmp_path / "alert_json.txt"))
    snort.on_step("syn_top_ports", "10.0.0.1", "10.0.0.2")
    snort.on_step("slow_syn", "10.0.0.1", "10.0.0.2")                  # a planned miss: nothing written
    lines = (tmp_path / "alert_json.txt").read_text().splitlines()
    assert len(lines) == 2
    assert {"timestamp", "src_addr", "src_port", "dst_addr", "dst_port", "proto", "gid", "sid", "rev",
            "msg", "priority"} <= set(json.loads(lines[0]))
    state = st.new_state(cfg)
    reader = alerts.AlertReader.for_run(cfg, str(tmp_path))
    reader.path = tmp_path / "alert_json.txt"
    found = alerts.read_new(reader, state)
    assert [(a["gid"], a["sid"]) for a in found] == [(122, 1), (1, 1000010)] or \
           sorted((a["gid"], a["sid"]) for a in found) == [(1, 1000010), (122, 1)]
    assert reader.malformed == 0


def test_fake_snort_acts_like_a_process(tmp_path):
    snort = fakes.FakeSnort(str(tmp_path / "a.txt"))
    assert snort.poll() is None
    snort_runner.stop_snort(snort)
    assert snort.poll() == 0 and not snort_runner.snort_alive(snort)


def test_fake_lab_blocked_flag_and_block_unblock(cfg):
    lab = fakes.FakeLab(cfg)
    state = st.new_state(cfg)
    assert lab.blocked is False
    res = lab.block_host(cfg, {"src_ip": "10.0.0.1", "reason": "scan"}, state)
    assert lab.blocked and "10.0.0.1" in state["active_blocks"] and res.data["applied_at"]
    again = lab.block_host(cfg, {"src_ip": "10.0.0.1", "reason": "scan"}, state)
    assert again.summary["summary"] == "already blocked"               # idempotent, like the real one
    assert lab.unblock_host(cfg, {"src_ip": "10.0.0.1"}, state).is_error is False
    assert lab.blocked is False and state["active_blocks"] == {}
    assert lab.unblock_host(cfg, {"src_ip": "10.0.0.1"}, state).is_error     # not blocked
    lab.blocked = True
    assert lab.blocked_sources == {"10.0.0.1"}


def test_fake_lab_nmap_scan_open_then_blocked(cfg, tmp_path):
    """The same scan before and after the block: open ports, then every port filtered,
    and the REAL infer_outcome turns that into "blocked"."""
    state = st.new_state(cfg)
    snort = fakes.FakeSnort(str(tmp_path / "alerts.txt"))
    lab = fakes.FakeLab(cfg, snort)

    first = lab.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "syn_top_ports"}, state)
    assert not first.is_error and first.summary["outcome"] == "ok"
    assert first.summary["hosts"][0]["open"][0]["port"] == 80
    assert Path(first.raw_file).exists()

    lab.blocked = True
    second = lab.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "syn_top_ports"}, state)
    assert second.summary["outcome"] == "blocked"
    assert second.summary["hosts"][0]["open"] == []
    assert state["attack"]["steps"][-1]["outcome"] == "blocked"
    # Snort listens before the drop flow, so the blocked scan was still seen
    assert len((tmp_path / "alerts.txt").read_text().splitlines()) == 4


def test_fake_lab_blocked_ping_sweep_hears_nothing(cfg):
    state = st.new_state(cfg)
    lab = fakes.FakeLab(cfg)
    up = lab.nmap_scan(cfg, {"target": "10.0.0.0/24", "scan_type": "ping_sweep"}, state)
    assert {h["ip"] for h in up.summary["hosts"]} == {"10.0.0.2", "10.0.0.3"}
    lab.blocked = True
    down = lab.nmap_scan(cfg, {"target": "10.0.0.0/24", "scan_type": "ping_sweep"}, state)
    assert down.summary["outcome"] == "blocked"


def test_fake_lab_restores_the_real_wrappers_even_when_they_raise(cfg):
    from agents.attack import nmap_wrapper
    real = nmap_wrapper._run_nmap
    lab = fakes.FakeLab(cfg)
    with pytest.raises(KeyError):
        lab.nmap_scan(cfg, {"scan_type": "no_such_scan_type", "target": "10.0.0.2"}, st.new_state(cfg))
    assert nmap_wrapper._run_nmap is real


def test_fake_lab_scapy_probe(cfg):
    state = st.new_state(cfg)
    lab = fakes.FakeLab(cfg)
    lab.nmap_scan(cfg, {"target": "10.0.0.2", "scan_type": "syn_top_ports"}, state)   # learn port 80
    open_probe = lab.scapy_probe(cfg, {"target": "10.0.0.2", "probe_type": "syn", "port": 80}, state)
    assert open_probe.summary["reply"] == "SA" and open_probe.summary["outcome"] == "ok"
    lab.blocked = True
    cut = lab.scapy_probe(cfg, {"target": "10.0.0.2", "probe_type": "syn", "port": 80}, state)
    assert cut.summary["reply"] == "no reply" and cut.summary["outcome"] == "blocked"


def test_fake_lab_ovs_keeps_the_flow_table_and_the_flag_in_step(cfg):
    lab = fakes.FakeLab(cfg)
    assert lab.ovs(cfg, ["ovs-ofctl", "add-flow", "s1", "priority=100,ip,nw_src=10.0.0.1,actions=drop"])[0] == 0
    assert lab.blocked
    assert "nw_src=10.0.0.1 actions=drop" in lab.ovs(cfg, ["ovs-ofctl", "dump-flows", "s1"])[1]
    lab.ovs(cfg, ["ovs-ofctl", "--strict", "del-flows", "s1", "priority=100,ip,nw_src=10.0.0.1"])
    assert not lab.blocked


# ------------------------------------------------- live checks (VM only)
@pytest.mark.skip(reason="VM only: snort -T accepts ids/local.rules and ids/snort.lua (every rule keyword valid on the pinned build)")
def test_live_snort_config_test():
    ...


@pytest.mark.skip(reason="VM only: snort.log really prints READY_MARKER ('Commencing packet processing') when stdout goes to a file")
def test_live_snort_ready_marker():
    ...


@pytest.mark.skip(reason="VM only: pingall + health check pass, h1 is s1-eth1, no route out of 10.0.0.0/24")
def test_live_lab_up():
    ...


@pytest.mark.skip(reason="VM only: each scan type / scapy probe fires its rule (SIDs 1000002-1000063), slow_syn is missed")
def test_live_each_technique_fires_its_rule():
    ...

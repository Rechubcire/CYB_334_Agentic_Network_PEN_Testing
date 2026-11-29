"""
tests/fakes.py — FakeLLM, FakeLab, FakeSnort: run the whole loop with no root,
no VM and no API key.  (Owners: everyone · Pseudocode §17.1)

`python -m controller --dry-run` calls build_dry_run_runtime(), which wires
these in place of the real lab, tools and model.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from xml.sax.saxutils import quoteattr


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


# ---------------------------------------------------------------- what Snort "says"
# One entry per technique: the alerts the REAL Snort is expected to raise for it
# (rules in ids/local.rules, gid 122 = port_scan inspector).  An empty list means
# "Snort misses it" - slow_syn, and the single scapy SYN, are the planned misses.
# tests/test_lab_ids.py checks every sid / msg here against the rules file.
PORT_SCAN_122 = {"gid": 122, "sid": 1, "proto": "TCP", "msg": "(port_scan) TCP portscan", "priority": 3}


def _rule(sid: int, proto: str, msg: str) -> dict:
    return {"gid": 1, "sid": sid, "proto": proto, "msg": msg, "priority": 3}


SNORT_ALERTS: dict[str, list[dict]] = {
    "ping_sweep":      [_rule(1000002, "ICMP", "LAB ping sweep (ICMP echo burst)")],
    "syn_top_ports":   [PORT_SCAN_122, _rule(1000010, "TCP", "LAB SYN scan (many SYNs, short window)")],
    "connect_scan":    [PORT_SCAN_122, _rule(1000020, "TCP", "LAB connect scan (RST after handshake)")],
    "service_version": [_rule(1000030, "TCP", "LAB nmap -sV probe GetRequest")],
    "slow_syn":        [],        # the planned miss: too slow for the thresholds
    "fragmented_syn":  [_rule(1000040, "IP", "LAB IP fragments (fragmented scan)")],
    "os_detect":       [_rule(1000050, "ICMP", "LAB OS detect (ICMP echo code 9)"),
                        _rule(1000051, "TCP", "LAB OS detect (TCP SYN+FIN+PSH+URG)")],
    "scapy_syn":       [],        # one SYN looks like a normal connection attempt
    "scapy_fin":       [_rule(1000060, "TCP", "LAB FIN probe (no connection)")],
    "scapy_xmas":      [_rule(1000061, "TCP", "LAB XMAS probe (FIN+PSH+URG)")],
    "scapy_null":      [_rule(1000062, "TCP", "LAB NULL probe (no flags)")],
    "scapy_ack":       [_rule(1000063, "TCP", "LAB ACK probe (no connection)")],
}


class FakeLab:
    """hosts = {10.0.0.2: open [80], 10.0.0.3: open [22, 8080]}; blocked = False.
    nmap_scan(cfg, args, state) writes a canned XML: real ports if not blocked,
    every port filtered if blocked. block_host / unblock_host flip `blocked`.

    The nmap and scapy handlers run the REAL wrappers (agents/attack/*) - step
    bookkeeping, XML parser, infer_outcome, known_hosts - with only the "run the
    command inside h1" call replaced.  So a dry run exercises the same code as a
    real run, up to the point where a real packet would leave.

    Only the attacker (cfg lab.attacker) ever sends traffic, so `blocked_sources`
    holds at most that address; `blocked` is the one-flag view of it."""

    is_fake = True     # lab.topology.stop_lab skips Mininet cleanup for fakes

    # index into cfg lab.targets -> {port: (service, product, version)}
    DEFAULT_HOSTS = {
        0: {80: ("http", "SimpleHTTPServer", "0.6")},
        1: {22: ("ssh", "OpenSSH", "8.9p1 Ubuntu"), 8080: ("http-proxy", None, None)},
    }
    TOP_PORTS = 100     # --top-ports 100 in SCAN_TYPES

    def __init__(self, cfg: Mapping[str, Any], snort: "FakeSnort | None" = None):
        self.cfg = cfg
        self.snort = snort
        self.attacker = cfg["lab"]["attacker"]
        self.blocked_sources: set[str] = set()
        self.hosts = {cfg["lab"]["targets"][i]: copy.deepcopy(ports)
                      for i, ports in self.DEFAULT_HOSTS.items()}
        self.calls: list[tuple[str, dict]] = []      # (tool, args): handy in tests
        self.on_stop: list = []                      # callbacks run once by stop()

    # ---- the blocked flag ------------------------------------------------
    @property
    def blocked(self) -> bool:
        return bool(self.blocked_sources)

    @blocked.setter
    def blocked(self, value: bool) -> None:
        if value:
            self.blocked_sources.add(self.attacker)
        else:
            self.blocked_sources.clear()

    def _is_blocked(self) -> bool:
        return self.attacker in self.blocked_sources

    def stop(self) -> None:
        """stop_lab() calls net.stop().  There is nothing to stop, but this is the
        end of the run (stop_runtime removed the flows first), so it is where the
        dry-run patches are undone: otherwise an in-process dry run would leave
        fake handlers in the tool registry for whatever runs next."""
        callbacks, self.on_stop = self.on_stop, []
        for callback in callbacks:
            callback()

    # ---- nmap -----------------------------------------------------------
    def nmap_scan(self, cfg, args, state):
        """Handler (same signature as agents.attack.nmap_wrapper.nmap_scan)."""
        from agents.attack import nmap_wrapper

        self.calls.append(("nmap_scan", dict(args)))
        real = nmap_wrapper._run_nmap
        # Swap only the "run nmap in h1" step; restore it even if the wrapper raises.
        nmap_wrapper._run_nmap = lambda c, argv, timeout_s: self._fake_nmap(args, argv)
        try:
            return nmap_wrapper.nmap_scan(cfg, args, state)
        finally:
            nmap_wrapper._run_nmap = real

    def _fake_nmap(self, args: Mapping[str, Any], argv: list[str]) -> tuple[int, str]:
        """Stands in for run_in_host(net, "h1", argv, timeout): writes the XML nmap
        would have written to the -oX file, tells FakeSnort what crossed s1-eth1."""
        xml_file = argv[argv.index("-oX") + 1]
        text, touched = self._nmap_xml(args)
        Path(xml_file).write_text(text, encoding="utf-8")
        if self.snort is not None:
            for ip in touched:
                self.snort.on_step(args["scan_type"], self.attacker, ip)
        return 0, ""

    def _nmap_xml(self, args: Mapping[str, Any]) -> tuple[str, list[str]]:
        """(nmap XML text, the lab hosts the scan sent packets to)."""
        scan_type, target = args["scan_type"], args["target"]
        blocked = self._is_blocked()
        sweep = "/" in target
        touched = [ip for ip in (self.hosts if sweep else [target]) if ip in self.hosts]
        total = 256 if sweep else 1           # a /24 is 256 addresses to nmap
        host_xml: list[str] = []

        # A drop flow only drops IP: ARP still works, so a blocked host that is
        # scanned for ports still shows as "up" (see the SCAN_TYPES comment).
        # A blocked ping sweep (--disable-arp-ping) hears nothing at all.
        # Snort sees the packets either way: it listens on h1's port, before the drop.
        for ip in touched:
            if scan_type == "ping_sweep":
                if not blocked:
                    host_xml.append(f'<host><status state="up" reason="echo-reply"/>'
                                    f'<address addr="{ip}" addrtype="ipv4"/></host>')
            else:
                host_xml.append(self._host_ports_xml(ip, args, blocked))

        text = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                f'<nmaprun scanner="nmap" args="fake {scan_type} {target}" version="7.80">\n'
                + "\n".join(host_xml) + "\n"
                f'<runstats><hosts up="{len(host_xml)}" down="{total - len(host_xml)}" total="{total}"/></runstats>\n'
                '</nmaprun>\n')
        return text, touched

    def _host_ports_xml(self, ip: str, args: Mapping[str, Any], blocked: bool) -> str:
        open_ports = self.hosts[ip]
        asked = args.get("ports")
        if asked:
            ports, extra = list(asked), ""
        else:                                  # "top 100": list only what is open
            ports = [] if blocked else sorted(open_ports)
            shared = "filtered" if blocked else "closed"
            extra = f'<extraports state="{shared}" count="{self.TOP_PORTS - len(ports)}"/>'
        rows = []
        for port in ports:
            if blocked:
                state, service = "filtered", ""
            elif port in open_ports:
                name, product, version = open_ports[port]
                state = "open"
                attrs = f"name={quoteattr(name)}"
                if args["scan_type"] == "service_version":     # -sV also reads product/version
                    if product:
                        attrs += f" product={quoteattr(product)}"
                    if version:
                        attrs += f" version={quoteattr(version)}"
                service = f"<service {attrs}/>"
            else:
                state, service = "closed", ""
            rows.append(f'<port protocol="tcp" portid="{int(port)}"><state state="{state}"/>{service}</port>')
        return (f'<host><status state="up" reason="arp-response"/>'
                f'<address addr="{ip}" addrtype="ipv4"/>'
                f'<ports>{extra}{"".join(rows)}</ports></host>')

    # ---- scapy ----------------------------------------------------------
    def scapy_probe(self, cfg, args, state):
        """Handler (same signature as agents.attack.scapy_wrapper.scapy_probe)."""
        from agents.attack import scapy_wrapper

        self.calls.append(("scapy_probe", dict(args)))
        real = scapy_wrapper._run_helper
        scapy_wrapper._run_helper = lambda argv, timeout_s: self._fake_probe(args)
        try:
            return scapy_wrapper.scapy_probe(cfg, args, state)
        finally:
            scapy_wrapper._run_helper = real

    def _fake_probe(self, args: Mapping[str, Any]) -> tuple[int, str]:
        """What scapy_probe_helper.py would print: {"reply": flags or null}."""
        probe, target, port = args["probe_type"], args["target"], args["port"]
        if self.snort is not None:
            self.snort.on_step(f"scapy_{probe}", self.attacker, target, dst_port=port)
        reply = None
        if not self._is_blocked() and target in self.hosts:
            is_open = port in self.hosts[target]
            if probe == "syn":
                reply = "SA" if is_open else "RA"
            elif probe in ("fin", "xmas", "null"):
                reply = None if is_open else "RA"      # open|filtered stays silent
            elif probe == "ack":
                reply = "R"                            # unfiltered either way
        return 0, json.dumps({"reply": reply})

    # ---- Open vSwitch ---------------------------------------------------
    def block_host(self, cfg, args, state):
        """Handler mirroring agents.response.flows.block_host without ovs-ofctl."""
        from controller.clock import now_iso
        from controller.execute import ToolResult

        self.calls.append(("block_host", dict(args)))
        ip = args["src_ip"]
        if ip in state["active_blocks"]:
            return ToolResult({"ok": True, "summary": "already blocked"})
        self.blocked_sources.add(ip)
        applied_at = now_iso()
        state["active_blocks"][ip] = {"applied_at": applied_at, "reason": args["reason"],
                                      "finding_ids": list(args.get("finding_ids", []))}
        return ToolResult({"ok": True, "summary": f"blocked {ip} on {cfg['lab']['switch']}"},
                          data={"applied_at": applied_at})

    def unblock_host(self, cfg, args, state):
        """Handler mirroring agents.response.flows.unblock_host."""
        from controller.execute import ToolResult

        self.calls.append(("unblock_host", dict(args)))
        ip = args["src_ip"]
        if ip not in state["active_blocks"]:
            return ToolResult.error("not blocked")
        self.blocked_sources.discard(ip)
        del state["active_blocks"][ip]
        return ToolResult({"ok": True, "summary": f"unblocked {ip}"})

    def ovs(self, cfg, argv: list[str]) -> tuple[int, str]:
        """Stands in for agents.response.flows._ovs: a tiny ovs-ofctl.  Only
        cleanup_flows() (the real one, called by stop_runtime) needs it, and it
        keeps `blocked_sources` and the "flow table" the same thing."""
        assert isinstance(argv, list)                     # never a shell string
        if argv[:2] == ["ovs-ofctl", "dump-flows"]:
            lines = [" cookie=0x0, priority=0 actions=NORMAL"]
            lines += [f" cookie=0x0, priority=100,ip,nw_src={ip} actions=drop"
                      for ip in sorted(self.blocked_sources)]
            return 0, "\n".join(lines) + "\n"
        if argv[:3] == ["ovs-ofctl", "--strict", "del-flows"]:
            self.blocked_sources.discard(argv[4].split("nw_src=")[1])
            return 0, ""
        if argv[:2] == ["ovs-ofctl", "add-flow"]:
            self.blocked_sources.add(argv[3].split("nw_src=")[1].split(",")[0])
            return 0, ""
        return 1, "unsupported fake ovs command"


class FakeSnort:
    """Appends canned alert_json lines for each scan type
    (e.g. syn_top_ports -> a port_scan sid; slow_syn -> nothing, to fake a miss).

    The lines have the exact shape Snort 3's alert_json writes (fields chosen in
    ids/snort.lua), so ids.alerts.read_new and the monitoring agent run for real.
    It also quacks like the subprocess.Popen that start_snort returns, so
    stop_snort(), snort_alive() and run_cycles() need no special case."""

    pid = 0

    def __init__(self, alert_path: str):
        self.alert_path = alert_path
        self.returncode: int | None = None
        Path(alert_path).parent.mkdir(parents=True, exist_ok=True)
        Path(alert_path).touch()                       # Snort creates the file at start

    def on_step(self, scan_type: str, src: str, dst: str, dst_port: int | None = None) -> None:
        """Append the alerts this technique causes (none for a planned miss)."""
        stamp = datetime.now(timezone.utc).strftime("%m/%d-%H:%M:%S.%f")   # snort -U format
        with open(self.alert_path, "a", encoding="utf-8") as fh:
            for rule in SNORT_ALERTS.get(scan_type, []):
                icmp = rule["proto"] == "ICMP"
                fh.write(json.dumps({
                    "timestamp": stamp, "src_addr": src, "src_port": 0 if icmp else 40000,
                    "dst_addr": dst, "dst_port": 0 if icmp else (dst_port or 80),
                    "proto": rule["proto"], "gid": rule["gid"], "sid": rule["sid"], "rev": 1,
                    "msg": rule["msg"], "priority": rule["priority"],
                }) + "\n")

    # ---- subprocess.Popen look-alike -------------------------------------
    def poll(self):
        return self.returncode

    def send_signal(self, _sig) -> None:
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9


# ------------------------------------------------------------------ the model
_REPLY_COUNTER = [0]


def _reply(text: str | None = None, tool: str | None = None,
           tool_input: dict | None = None) -> SimpleNamespace:
    """A reply shaped like the SDK's response object (see FakeLLM's docstring)."""
    content = []
    if text:
        content.append(SimpleNamespace(type="text", text=text))
    if tool:
        _REPLY_COUNTER[0] += 1
        content.append(SimpleNamespace(type="tool_use", id=f"toolu_dry_{_REPLY_COUNTER[0]}",
                                       name=tool, input=tool_input or {}))
    return SimpleNamespace(content=content, stop_reason="tool_use" if tool else "end_turn",
                           usage=SimpleNamespace(input_tokens=200, output_tokens=60))


def default_attack_script(cfg: Mapping[str, Any]) -> list[SimpleNamespace]:
    """The Attack Agent's scripted replies for a dry run.  NOT adaptive: it is a
    fixed story that lets the loop run - noisy scans, a block, then quieter tries
    that come back "blocked" - so every code path gets exercised.

    One attack turn = TWO model calls: the loop calls the model again after a
    tool result, and a text-only reply is what ends the turn.  So each step is a
    (tool call, closing text) pair, and the last reply is the DONE that stops the run."""
    web = cfg["lab"]["targets"][0]
    steps = [
        ("First I need to know which hosts are up.",
         "nmap_scan", {"target": cfg["lab"]["cidr"], "scan_type": "ping_sweep"}),
        ("Both hosts answered; a fast SYN scan will show the web host's open ports.",
         "nmap_scan", {"target": web, "scan_type": "syn_top_ports"}),
        ("Port 80 was open; I want to know which service runs on it.",
         "nmap_scan", {"target": web, "scan_type": "service_version", "ports": [80]}),
        ("That scan found nothing where port 80 was open before, so I was probably "
         "detected; one quiet SYN probe will tell me if I am cut off.",
         "scapy_probe", {"target": web, "probe_type": "syn", "port": 80}),
        ("Still silent. A very slow scan of port 80 is the quietest option left.",
         "nmap_scan", {"target": web, "scan_type": "slow_syn", "ports": [80]}),
    ]
    script: list[SimpleNamespace] = []
    for reason, tool, tool_input in steps:
        script.append(_reply(reason, tool, tool_input))
        script.append(_reply("Result noted."))               # ends this turn
    script.append(_reply("DONE: every technique came back blocked, so I am stopping."))
    return script


class DryRunLLM(FakeLLM):
    """FakeLLM that answers by agent instead of from one shared list.

    attack     : the next scripted reply (a fixed story, then DONE)
    response   : block the source of a scan finding (once), then answer the JSON
                 list the prompt asks for; severities come from the real rubric
    monitoring : "{}" (the optional labeler then falls back to Snort's msg)
    report     : a tiny HTML page (only used with --llm-report)
    FakeLLM.call_model does the bookkeeping (what was sent, token counters)."""

    def __init__(self, attack_script: list):
        super().__init__([])
        self.attack_script = list(attack_script)

    def call_model(self, cfg, agent, system_prompt, tools, messages, state, **options):
        self.replies = [self._next(cfg, agent, messages, state)]
        return super().call_model(cfg, agent, system_prompt, tools, messages, state, **options)

    def _next(self, cfg, agent, messages, state):
        if agent == "attack":
            return self.attack_script.pop(0) if self.attack_script else _reply("DONE: nothing left to try.")
        if agent == "response":
            return self._response_reply(cfg, messages, state)
        if agent == "report":
            return _reply("<html><body><h1>Dry-run report</h1><p>Scripted run.</p></body></html>")
        return _reply("{}")

    def _response_reply(self, cfg, messages, state):
        from agents.response.rubric import rubric_severity

        # The task message carries "NEW FINDINGS:\n<json list>\n\nSTATE:..."
        match = re.search(r"NEW FINDINGS:\n(.*?)\n\nSTATE:", str(messages[0].get("content")), re.S)
        try:
            ids = [f["id"] for f in json.loads(match.group(1))]
        except (AttributeError, ValueError, KeyError, TypeError):
            ids = []
        findings = [f for f in state["findings"] if f["id"] in ids]
        scan_sids = set(cfg["response"]["scan_sids"])
        scan_gids = set(cfg["response"]["scan_gids"])

        def is_scan(f) -> bool:
            return bool(set(f.get("snort_sids", [])) & scan_sids
                        or set(f.get("snort_gids", [])) & scan_gids)

        # Stage 1 (only the task message so far): block a scanning source not yet blocked.
        if len(messages) == 1:
            todo = next((f for f in findings if is_scan(f) and f["src"] not in state["active_blocks"]), None)
            if todo is not None:
                return _reply(f"{todo['id']} is a port scan from {todo['src']}; blocking it.",
                              "block_host", {"src_ip": todo["src"],
                                             "reason": f"{todo['id']}: port scan ({todo['alert_count']} alerts)"})

        decisions = []
        for f in findings:
            blocked = is_scan(f) and f["src"] in state["active_blocks"]
            decisions.append({"finding_id": f["id"], "severity": rubric_severity(f, state, cfg=cfg),
                              "action": "block_host" if blocked else "monitor",
                              "reason": "scan source blocked" if blocked else "not a port scan; log it"})
        return _reply(json.dumps(decisions))


def build_dry_run_runtime(cfg: Mapping[str, Any], state: dict, runtime: dict) -> None:
    """Fill runtime like controller.run.start_runtime does for a real run:
    runtime["net"] = FakeLab(cfg); runtime["snort"] = FakeSnort(<run_dir>/alert_json.txt);
    runtime["reader"] = AlertReader.for_run(cfg, run_dir); runtime["llm"] = FakeLLM(script)
    and point controller.execute.HANDLER_OVERRIDES at the fake handlers.

    Also undoes its two process-wide patches (the tool overrides and the fake
    ovs-ofctl) when the run ends: FakeLab.stop() runs `restore`, which is also in
    runtime["restore"] for tests that never reach stop_runtime."""
    from agents.response import flows
    from controller import execute
    from controller.log import log_event
    from ids.alerts import AlertReader

    run_dir = state["run_dir"]
    snort = FakeSnort(str(Path(run_dir) / cfg["snort"]["alert_file_name"]))
    lab = FakeLab(cfg, snort)
    runtime["net"] = lab
    runtime["snort"] = snort
    runtime["reader"] = AlertReader.for_run(cfg, run_dir)
    runtime["llm"] = DryRunLLM(default_attack_script(cfg))

    # Tools: the registry runs these instead of the real handlers.  Scope checks
    # and argument validation are NOT overridden - they run for real.
    overrides = {"nmap_scan": lab.nmap_scan, "scapy_probe": lab.scapy_probe,
                 "block_host": lab.block_host, "unblock_host": lab.unblock_host}
    previous = {name: execute.HANDLER_OVERRIDES.get(name) for name in overrides}
    execute.HANDLER_OVERRIDES.update(overrides)
    # cleanup_flows() (called by stop_runtime) talks to ovs-ofctl directly; point it at the fake.
    real_ovs = flows._ovs
    flows._ovs = lab.ovs

    def restore() -> None:
        for name, handler in previous.items():
            if handler is None:
                execute.HANDLER_OVERRIDES.pop(name, None)
            else:
                execute.HANDLER_OVERRIDES[name] = handler
        flows._ovs = real_ovs

    runtime["restore"] = restore
    lab.on_stop.append(restore)
    log_event("lab_up", hosts={"h1": cfg["lab"]["attacker"], "h2": cfg["lab"]["targets"][0],
                               "h3": cfg["lab"]["targets"][1]}, ports=[], dry_run=True)

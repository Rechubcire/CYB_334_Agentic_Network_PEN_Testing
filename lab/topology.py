"""
lab/topology.py — the Mininet lab: one switch, three hosts, no way out.
(Owner: R1 · Pseudocode §8)

    h1 10.0.0.1 (attacker) --- s1-eth1 \
    h2 10.0.0.2 (web :80)  --- s1-eth2  s1  (Open vSwitch standalone bridge, no controller)
    h3 10.0.0.3 (ssh :22, listener :8080) --- s1-eth3 /

NO NAT node and NO default route on any host: nothing inside Mininet can
reach outside 10.0.0.0/24.  The only traffic leaving the VM is the
controller's HTTPS call to the LLM API (from the root namespace).

Mininet needs root and is imported lazily, so this module can be imported
on a laptop for tests.
"""

from __future__ import annotations

from typing import Any, Mapping

# Host names in link order — the order makes h1's port s1-eth1 (cfg lab.ids_port).
HOST_ORDER = ("h1", "h2", "h3")


def host_ips(cfg: Mapping[str, Any]) -> dict[str, str]:
    """{'h1': attacker, 'h2': targets[0], 'h3': targets[1]} from the config."""
    lab = cfg["lab"]
    return {"h1": lab["attacker"], "h2": lab["targets"][0], "h3": lab["targets"][1]}


def build_topo(cfg: Mapping[str, Any]):
    """Return a Mininet Topo for the lab (declaration only — nothing starts here)."""
    from mininet.topo import Topo  # type: ignore

    prefix = cfg["lab"]["cidr"].split("/")[1]
    ips = host_ips(cfg)
    switch_name = cfg["lab"]["switch"]

    class LabTopo(Topo):
        def build(self):
            s1 = self.addSwitch(switch_name)
            for name in HOST_ORDER:
                # defaultRoute=None: no route anywhere but the lab subnet
                host = self.addHost(name, ip=f"{ips[name]}/{prefix}", defaultRoute=None)
                self.addLink(host, s1)   # h1 first -> s1-eth1, h2 -> s1-eth2, h3 -> s1-eth3

    return LabTopo()


# ---------------------------------------------------------------- start / stop
def _lab_ping_failures(net, cfg: Mapping[str, Any]) -> list[str]:
    """Ping every host from every other host once; return the pairs that failed
    ("h1->h2" ...).  Same idea as net.pingAll(), but it names the failing pairs
    (the §8 error message needs them) and runs ping as an argument list inside
    each host via run_in_host() — no shell string."""
    ips = host_ips(cfg)
    failed: list[str] = []
    for src in HOST_ORDER:
        for dst in HOST_ORDER:
            if src == dst:
                continue
            # -c 1: one echo; -W 2: wait at most 2 s for the reply
            code, _ = run_in_host(net, src, ["ping", "-c", "1", "-W", "2", ips[dst]], timeout=10)
            if code != 0:
                failed.append(f"{src}->{dst}")
    return failed


def _wait_ports_up(net, switch_name: str, timeout_s: float) -> list[str]:
    """Wait until every switch-side port (s1-eth1..3) reports UP; return their names.
    Raises RuntimeError("lab not healthy: ...") if one is still down at the deadline."""
    import time

    switch = net.get(switch_name)
    # intfList() also holds the switch's loopback "lo"; skip it
    ports = [i for i in switch.intfList() if i.name != "lo"]
    deadline = time.monotonic() + timeout_s
    while True:
        down = [i.name for i in ports if not i.isUp()]
        if not down:
            return [i.name for i in ports]
        if time.monotonic() >= deadline:
            raise RuntimeError(f"lab not healthy: switch ports still down after {timeout_s} s: {down}")
        time.sleep(0.2)


def start_lab(cfg: Mapping[str, Any]):
    """Build and start the network; return the Mininet object.  (Pseudocode §8)

    - clean leftovers first (mininet.clean.cleanup(), same as `mn -c`)
    - Mininet(topo=build_topo(cfg), switch=OVSBridge, controller=None,
              autoSetMacs=True)   # OVSBridge == `--switch ovsbr`
    - net.start(); wait until the three switch ports are up (timeouts.lab_up_s)
    - net.pingAll() — any loss -> raise RuntimeError("lab not healthy: ...")
    - check h1's switch-side interface name == cfg["lab"]["ids_port"]
    - log_event("lab_up", hosts=host_ips(cfg), ports=[...])
    """
    # Mininet is imported here, not at the top: it only exists (and only works)
    # on the lab VM, as root.
    from mininet.clean import cleanup  # type: ignore
    from mininet.net import Mininet  # type: ignore
    from mininet.node import OVSBridge  # type: ignore

    from controller.log import log_event

    cleanup()                                    # leftovers from a crashed run
    net = Mininet(topo=build_topo(cfg), switch=OVSBridge, controller=None,
                  autoSetMacs=True)              # autoSetMacs: h1=00:..:01 etc., easy to read in dumps
    try:
        net.start()
        ports = _wait_ports_up(net, cfg["lab"]["switch"], cfg["timeouts"]["lab_up_s"])

        failed = _lab_ping_failures(net, cfg)
        if failed:
            raise RuntimeError(f"lab not healthy: pings failed: {', '.join(failed)}")

        # Snort listens on cfg lab.ids_port; it must really be h1's switch-side port.
        links = net.get("h1").connectionsTo(net.get(cfg["lab"]["switch"]))
        h1_port = links[0][1].name if links else None
        if h1_port != cfg["lab"]["ids_port"]:
            raise RuntimeError(f"lab not healthy: h1 is on {h1_port}, "
                               f"but config lab.ids_port is {cfg['lab']['ids_port']}")
    except Exception:
        # Do not leave a half-built lab behind for the next run to trip over.
        try:
            net.stop()
        finally:
            cleanup()
        raise

    log_event("lab_up", hosts=host_ips(cfg), ports=ports)
    return net


def stop_lab(net) -> None:
    """stop_services(net); net.stop(); mininet.clean.cleanup(); log_event("lab_down")."""
    from controller.log import log_event
    from lab.services import stop_services

    # Each step is isolated: a failure in one must not skip the others, or the
    # next run starts on top of leftovers.
    errors: list[str] = []
    for name, step in (("stop_services", lambda: stop_services(net)),
                       ("net.stop", net.stop)):
        try:
            step()
        except Exception as exc:
            errors.append(f"{name}: {exc}")
    # tests.fakes.FakeLab sets is_fake: it has no namespaces to clean, and
    # `mn -c` on the developer's machine would be both useless and unwelcome.
    if not getattr(net, "is_fake", False):
        try:
            from mininet.clean import cleanup  # type: ignore
            cleanup()
        except Exception as exc:
            errors.append(f"cleanup: {exc}")
    log_event("lab_down", errors=errors)


# ------------------------------------------------- the running network handle
# Tool handlers only get (cfg, args, state), and the state must stay JSON, so
# the live Mininet object is kept here.  controller.run.start_runtime() calls
# set_net() right after start_lab(); stop_runtime() clears it.
_NET = None


def set_net(net) -> None:
    global _NET
    _NET = net


def get_net():
    """The running Mininet network. Raises if the lab is not up (e.g. a handler
    called outside a real run) instead of silently running on the VM itself."""
    if _NET is None:
        raise RuntimeError("lab is not running (no Mininet network)")
    return _NET


def run_in_host(net, host: str, argv: list[str], timeout: float) -> tuple[int, str]:
    """Run a command inside a Mininet host's namespace and return (exit code, output).

    Shared helper for the nmap / scapy wrappers and services (Pseudocode: "IN h1").
    Always an argument list — never a shell string built from model input.
    On timeout the process is killed and subprocess.TimeoutExpired is re-raised,
    so the caller can close its step with "timed out".  (Owner: R2, shared with R1)
    """
    import subprocess

    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise TypeError("run_in_host needs an argument list of strings")
    # Mininet's Host.popen runs argv inside the host's namespace (via mnexec);
    # a list (not a string) means no shell is involved.
    proc = net.get(host).popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    text = out.decode("utf-8", "replace") if isinstance(out, bytes) else (out or "")
    return proc.returncode, text

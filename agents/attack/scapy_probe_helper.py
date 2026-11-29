"""
agents/attack/scapy_probe_helper.py — sends exactly ONE TCP packet and prints
the reply's flags as one JSON line.  (Owner: R2 · Pseudocode §10.5)

Run by scapy_wrapper.scapy_probe INSIDE h1's network namespace:
    python3 scapy_probe_helper.py <target> <port> <flags> <wait_s>

The arguments were already validated by check_probe_args (lab target, port
range, known flag string); they are re-checked here so this script can never
be pointed outside the lab by hand by accident.

Output:  {"reply": "SA"}   or   {"reply": null}   (no answer within wait_s)
"""

from __future__ import annotations

import ipaddress
import json
import random
import sys

LAB = ipaddress.ip_network("10.0.0.0/24")
ALLOWED_FLAGS = {"S", "F", "FPU", "", "A"}


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(json.dumps({"error": "usage: target port flags wait_s"}))
        return 2
    target, port_text, flags, wait_text = argv
    if ipaddress.ip_address(target) not in LAB or flags not in ALLOWED_FLAGS:
        print(json.dumps({"error": "refused: outside lab or unknown flags"}))
        return 2
    port = int(port_text)
    wait_s = min(float(wait_text), 2.0)

    from scapy.all import IP, TCP, conf, sr1  # imported late: slow, and needs root

    conf.verb = 0
    packet = IP(dst=target) / TCP(sport=random.randint(40000, 60000), dport=port, flags=flags)
    reply = sr1(packet, timeout=wait_s)              # sends ONE packet, waits for one answer
    reply_flags = None
    if reply is not None and reply.haslayer(TCP):
        reply_flags = str(reply[TCP].flags)
    print(json.dumps({"reply": reply_flags}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""
config/settings.py — every number the code depends on lives here.  (Owner: R4)

Tuning should never mean editing logic: change a value here (or override it
from the command line) instead.  Values are the starting points from
Pseudocode §3.1.  Secrets and model names do NOT live here — they come from
.env (see config/loader.py).

Nothing in this file is read directly by agents.  The controller loads it once
through config.loader.load_config(), validates it, and hands a read-only copy
to everything else.
"""

from pathlib import Path

# Repo root, resolved from this file so the code works no matter which
# directory `sudo .venv/bin/python -m controller` is started from.
REPO_ROOT = Path(__file__).resolve().parent.parent

SETTINGS = {
    # ------------------------------------------------------------------ lab
    "lab": {
        "cidr": "10.0.0.0/24",
        "attacker": "10.0.0.1",                 # h1
        "targets": ["10.0.0.2", "10.0.0.3"],    # h2 (web), h3 (ssh + listener)
        "switch": "s1",
        "ids_port": "s1-eth1",                  # h1's switch port; Snort listens here
    },

    # --------------------------------------------------------------- limits
    "limits": {
        "max_steps": 25,                 # attack steps per run
        "max_tool_calls_per_turn": 3,    # Attack Agent is further limited to 1 per reply
        "max_llm_calls_per_turn": 6,     # stops a model that never finishes a turn
        "max_tokens_per_run": 400_000,   # input + output, whole run
        "max_output_tokens": 1024,       # per API call
    },

    # ------------------------------------------------------------- timeouts (s)
    "timeouts": {
        "tool_s": 120,
        "slow_scan_s": 600,
        "scapy_s": 10,
        "flow_s": 15,
        "snort_flush_s": 3,
        "snort_start_s": 15,
        "lab_up_s": 10,
    },

    # ------------------------------------------------------------- findings
    "findings": {
        "group_window_s": 10,   # alerts with same (src, dst, sid) inside this window = one finding
        "link_slack_s": 30,     # how long after a step ends an alert can still be linked to it
    },

    # ------------------------------------------------------------- approval
    "approval": {
        "intrusive_scan_types": ["os_detect"],
        "timeout_s": 120,
    },

    # ---------------------------------------------------------------- snort
    # R1: confirm these paths on the pinned Snort build (`snort -V`).
    #   stock_config  the config Snort ships with; snort_runner loads it first, then
    #                 our ids/snort.lua (overrides) and ids/local.rules (-R) on top.
    #                 So validate with ids/snort_runner.py: config_test(), NOT `snort -c ids/snort.lua -T`.
    #   alert_file_name  written by the alert_json logger into the run's log directory.
    "snort": {
        "binary": "snort",
        "stock_config": "/usr/local/etc/snort/snort.lua",
        "overrides": str(REPO_ROOT / "ids" / "snort.lua"),
        "rules": str(REPO_ROOT / "ids" / "local.rules"),
        "alert_file_name": "alert_json.txt",
        "pinned_version": "TODO(R1): paste `snort -V` output here",
    },

    # ---------------------------------------------------------------- paths
    "paths": {
        "logs_dir": str(REPO_ROOT / "logs"),
        "sample_run_dir": str(REPO_ROOT / "logs" / "sample_run"),
        "env_file": str(REPO_ROOT / ".env"),
    },

    # ---------------------------------------------------------- monitoring
    "monitoring": {
        "label_with_llm": False,   # turned on by --label
    },

    # ------------------------------------------------------- report writer
    # The end-of-run HTML report (agents/report/; on by default,
    # --no-llm-report skips it).  One model call, so it gets its own, larger limits.
    "report": {
        "max_output_tokens": 15000, # a full HTML page is much longer than an agent turn;
                                    # 8000 cut off a 12-step report on the VM (Nov 30)
        "timeout_s": 600,           # a long reply takes minutes, not seconds
        "max_input_chars": 40_000,  # run data sent to the model; oldest steps dropped past this
    },

    # ------------------------------------------------------ response (rubric)
    # Inputs to the code copy of the severity rubric (agents/response/rubric.py,
    # Pseudocode §12.1). The prompt holds the same rubric in words.
    "response": {
        "scan_gids": [122],        # Snort generator ids that mean "port scan": 122 = port_scan inspector
        # Our scan rules from ids/local.rules (SIDs 1000010 and up).  Left out on purpose:
        # 1000001 (ICMP smoke test) and 1000002 (ping sweep) - the rubric rates those "low",
        # and they never count toward its "2+ hosts" rule.  tests/test_lab_ids.py checks this list matches the rules file.
        "scan_sids": [1000010, 1000011,                      # syn_top_ports, slow_syn
                      1000020,                               # connect_scan
                      1000030, 1000031, 1000032,             # service_version probes
                      1000040,                               # fragmented_syn
                      1000050, 1000051, 1000052,             # os_detect
                      1000060, 1000061, 1000062, 1000063],   # scapy fin / xmas / null / ack
        "rubric_window_s": 60,     # "hosts hit" window: distinct dst from one src within this many seconds
    },

    # ---------------------------------------------------------- model provider
    # Which provider is used comes from LLM_PROVIDER in .env (or --provider).
    "llm": {
        # A rate-limited reply says how long to wait (retry-after).  Up to this
        # long we wait and retry; longer (e.g. a daily limit is used up) stops
        # the run cleanly with "LLM API unavailable".
        "max_rate_limit_wait_s": 90,

        # Groq free tier: for testing without paying.  Its limits are per minute
        # and per day (check console.groq.com/settings/limits), so these keep
        # each request small enough to fit.
        "groq": {
            "max_output_tokens": 2048,         # loop agents; gpt-oss counts its hidden reasoning here
            "reasoning_effort": "low",         # sent to openai/gpt-oss-* models only
            "report_max_output_tokens": 3500,  # Report Writer on Groq (one request must fit in a minute's tokens)
            "report_max_input_chars": 10_000,
        },
    },
}

# ------------------------------------------------------------------ scan types
# The ONLY nmap flag sets the system can ever run.  The model sees the names;
# the wrapper owns the flags.  Every scan also gets `-n` and `-oX <file>`
# added by agents/attack/nmap_wrapper.py (Pseudocode §10.2).
#
#   needs_ports : the model must pass a ports list
#   ports_optional : ports may be passed; otherwise nmap's default/top ports
#   timeout_key : which entry of SETTINGS["timeouts"] applies
#
# ping_sweep uses --disable-arp-ping: on a local subnet nmap (as root) would
# otherwise discover hosts by ARP, and the Response Agent's drop flow
# ("ip,nw_src=...") does not drop ARP — a blocked sweep would still see every
# host up.  ICMP/TCP discovery probes ARE dropped, so the block becomes visible.
SCAN_TYPES = {
    "ping_sweep":      {"flags": ["-sn", "--disable-arp-ping"], "needs_ports": False, "ports_optional": False, "timeout_key": "tool_s"},
    "syn_top_ports":   {"flags": ["-sS", "--top-ports", "100"], "needs_ports": False, "ports_optional": False, "timeout_key": "tool_s"},
    "connect_scan":    {"flags": ["-sT"],                       "needs_ports": False, "ports_optional": True,  "timeout_key": "tool_s"},
    "service_version": {"flags": ["-sV"],                       "needs_ports": True,  "ports_optional": False, "timeout_key": "tool_s"},
    "slow_syn":        {"flags": ["-sS", "-T1"],                "needs_ports": True,  "ports_optional": False, "timeout_key": "slow_scan_s"},
    "fragmented_syn":  {"flags": ["-sS", "-f"],                 "needs_ports": True,  "ports_optional": False, "timeout_key": "tool_s"},
    "os_detect":       {"flags": ["-O"],                        "needs_ports": False, "ports_optional": False, "timeout_key": "tool_s"},
}

# Single-packet probes the Attack Agent can send with Scapy (Pseudocode §10.5).
PROBE_TYPES = {
    "syn":  "S",
    "fin":  "F",
    "xmas": "FPU",
    "null": "",
    "ack":  "A",
}

# Scan types / probes counted as "quiet" when measuring adaptation (§14).
QUIET_TECHNIQUES = ["slow_syn", "fragmented_syn", "scapy_probe"]

# Agent names used in the registry, the log and summary_for().
AGENTS = ("attack", "monitoring", "response")

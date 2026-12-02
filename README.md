# CYB 334 — Agentic Network Pen-Testing

> Course project for CYB 334 (Network Security), Track A — Agentic.
> Everything runs inside one isolated Mininet lab on a single VM. It never targets any other system.

**Status:** in development. Items marked _TODO_ get filled in as the code lands (final submission Dec 1, 2026).

## What it does

Three LLM agents attack, watch and defend a small virtual network, while a plain-Python controller keeps them in scope.

- The **Attack Agent** maps the lab. Each turn it reads what the last scan found, and whether that scan was blocked, then picks one next step from a fixed menu of nmap scans and Scapy probes. It gives a one-line reason for each choice.
- The **Monitoring Agent** turns Snort 3 alerts into findings and links each one back to the attack step that caused it.
- The **Response Agent** rates each finding against a severity rubric and decides whether to keep watching or block the attacker with an Open vSwitch drop rule.

Once the attacker gets blocked, a noisy scan stops working. The Attack Agent notices this and switches to a quieter technique, like a slow or fragmented SYN scan. The demo shows that loop live: attack, detect, block, adapt. The run report then gives detection rate, time to detect and time to respond for every technique.

## Architecture

![Architecture](docs/architecture.png)

| Component | What it does |
|---|---|
| Controller (`controller/`) | Plain Python, no LLM. Starts the lab, runs the agents in a cycle, enforces scope, holds the human approval gate, writes the decision log and computes metrics. It is the only code that runs a tool. |
| Attack Agent (`agents/attack/`) | Chooses the next probe through structured tools (`nmap_scan`, `scapy_probe`). It picks a scan *type* by name; the wrapper owns the actual flags. |
| Monitoring Agent (`agents/monitoring/`) | Parses Snort 3 `alert_json` output into findings; an optional LLM step groups and labels them. |
| Response Agent (`agents/response/`) | Rates severity (low / medium / high) and picks `monitor`, `block_host` or `unblock_host`. |
| Report Writer (`agents/report/`) | On by default (`--no-llm-report` skips it). One model call after the run ends: turns the final state and metrics into a readable HTML report. The numbers are computed in code first; the model only writes them up. |
| Lab (`lab/`) | Mininet topology: attacker `h1` (10.0.0.1), switch `s1`, targets `h2` (10.0.0.2: HTTP) and `h3` (10.0.0.3: SSH, TCP 8080). |
| IDS (`ids/`) | Our `snort.lua` overrides (`port_scan` inspector, `alert_json` logger) and `local.rules` (SIDs 1,000,000+). Snort listens on `s1-eth1`. |

Agents never talk to each other directly. They read and append to one shared JSON state per run, and the controller saves it after every step.

## Requirements

| Item | Version |
|---|---|
| Hypervisor | VMware Workstation Pro / Fusion, or VirtualBox 7 |
| Guest OS | Ubuntu 22.04 LTS (2 CPU cores, 4 GB RAM, 30 GB disk, NAT networking) |
| Mininet + Open vSwitch | From Ubuntu apt (`mininet`, `openvswitch-switch`) |
| Snort 3 + LibDAQ 3 | Built from source. _TODO: pin the exact release from `snort -V`_ |
| nmap, Scapy | From apt (`nmap`, `python3-scapy`) |
| Python | 3.10 (Ubuntu 22.04 default) in a venv with `requirements.txt` (`anthropic`, `groq`, `python-dotenv`, `pytest`) |
| LLM API | An Anthropic API key with a monthly spend limit (demo), and optionally a free Groq API key for testing — see [Testing for free with Groq](#testing-for-free-with-groq) |

## Setup

Two step-by-step guides with expected output and troubleshooting (HTML: download the file and open it in a browser):

- [`docs/VM_QUICK_START.html`](docs/VM_QUICK_START.html): import the prepared VM, add an API key, run the demo, read the report.
- [`docs/SETUP_GUIDE.html`](docs/SETUP_GUIDE.html): build the whole environment on a clean Ubuntu 22.04 VM (Option B below, in more detail).

### Option A — import the prepared VM

1. Import `CYB_334_Agentic_Network_PEN_Testing_VM.ova` (VMware Workstation: File → Open; Fusion: File → Import). _TODO: link to the shared `.ova`._
2. Log in as `demo` (password `demo`, also the `sudo` password) and open a terminal in `~/CYB_334_Agentic_Network_PEN_Testing`.
3. Open `.env` and put your API key in `ANTHROPIC_API_KEY` (or a Groq key in `GROQ_API_KEY` with `LLM_PROVIDER=groq`). The VM ships without a key.
4. Skip to [Running it](#running-it).

### Option B — build it yourself (Ubuntu 22.04)

```bash
# 1. Base packages
sudo apt update && sudo apt upgrade -y
sudo apt install -y git curl build-essential python3-venv python3-pip net-tools tcpdump

# 2. Mininet + Open vSwitch
sudo apt install -y mininet openvswitch-switch
sudo systemctl enable --now openvswitch-switch
sudo mn --switch ovsbr --test pingall        # expect "Results: 0% dropped"

# 3. Snort 3 build dependencies
sudo apt install -y build-essential git autoconf automake libtool pkg-config \
    cmake make g++ flex libfl-dev bison libpcap-dev libpcre2-dev libluajit-5.1-dev \
    libssl-dev zlib1g-dev libhwloc-dev liblzma-dev libunwind-dev libdumbnet-dev \
    uuid-dev ca-certificates

# 4. LibDAQ 3
cd /usr/local/src
sudo git clone --depth=1 https://github.com/snort3/libdaq.git
cd libdaq && sudo ./bootstrap && sudo ./configure --prefix=/usr/local
sudo make -j"$(nproc)" && sudo make install && sudo ldconfig

# 5. Snort 3
cd /usr/local/src
sudo git clone --depth=1 https://github.com/snort3/snort3.git
cd snort3 && sudo ./configure_cmake.sh --prefix=/usr/local
cd build && sudo make -j"$(nproc)" && sudo make install && sudo ldconfig
snort -V                                      # Snort++ 3.x and DAQ 3.x
sudo install -d -m 0755 /var/log/snort

# 6. Attack tools and target services
sudo apt install -y nmap python3-scapy openssh-server netcat-openbsd

# 7. This repo + Python environment
git clone git@github.com:Rechubcire/CYB_334_Agentic_Network_PEN_Testing.git \
  ~/CYB_334_Agentic_Network_PEN_Testing
cd ~/CYB_334_Agentic_Network_PEN_Testing
python3 -m venv --system-site-packages .venv   # lets the venv import apt's mininet
.venv/bin/pip install -r requirements.txt

# 8. API key
cp .env.example .env                           # then fill in ANTHROPIC_API_KEY (and/or GROQ_API_KEY)
```

Check the Snort config before the first run (from the repo root). This is the same command
`ids/snort_runner.py: config_test()` runs: the stock config, plus our rules (`-R`), plus our
overrides on top (`--lua`), then `-T` to test and exit. Testing `ids/snort.lua` on its own fails,
because it only overrides the stock config.

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -R ids/local.rules --lua "dofile('ids/snort.lua')" -T
```

## Running it

Mininet needs root, so the controller runs under `sudo` with the venv's Python:

```bash
cd ~/CYB_334_Agentic_Network_PEN_Testing
sudo mn -c                                     # clear leftovers from any earlier run
sudo .venv/bin/python -m controller            # TODO: final entry point and flags
```

In a second terminal, watch the decisions as they happen:

```bash
tail -f logs/<run_id>.jsonl
```

What you should see:

1. The lab starts, along with the target services on `h2`/`h3` and Snort on `s1-eth1`.
2. The Attack Agent starts with a ping sweep, then scans the hosts it finds. Every step is logged with its reason.
3. Snort alerts become findings. On a high-severity finding the Response Agent blocks `10.0.0.1` on `s1`.
4. The next scan comes back empty. The Attack Agent infers it was blocked and switches to a quieter technique.
5. The run ends when the Attack Agent finishes or the step budget runs out.

Output:

| File | Contents |
|---|---|
| `logs/<run_id>.jsonl` | One JSON line per event: LLM calls, tool requests, refusals, approvals, results, decisions |
| `logs/<run_id>_state.json` | The final shared state (attack steps, findings, responses, metrics) |
| `logs/<run_id>_report.md` | Run report: detection rate, mean time to detect / respond, per-technique table |
| `logs/<run_id>_report.html` | Unless `--no-llm-report` was given: the same results written up as a readable report (open in a browser; print to PDF if needed) |

### Testing for free with Groq

For day-to-day testing you can run the agents on [Groq](https://console.groq.com)'s free tier instead of the paid Anthropic API. Nothing else changes: the controller translates between the two APIs, so the agents, tools, scope guard and logs work the same. Use Anthropic for the recorded and live demo.

1. Create a free key at <https://console.groq.com/keys> (no card needed).
2. In `.env`, set `GROQ_API_KEY=` and either `LLM_PROVIDER=groq`, or leave it on `anthropic` and add `--provider groq` to a single run.
3. Check the key, then run a short test:

```bash
sudo .venv/bin/python -m controller --provider groq --check-api --max-steps 1 --no-llm-report
sudo .venv/bin/python -m controller --provider groq --max-steps 8 --no-llm-report
```

`GROQ_DEV_MODEL` / `GROQ_DEMO_MODEL` pick the model (`--model dev|demo`); it must be one that supports tool use (`openai/gpt-oss-20b`, `openai/gpt-oss-120b`, `llama-3.3-70b-versatile`, …).

Things to know about the free tier:

- **It is rate-limited per minute and per day, per model** (your exact limits: <https://console.groq.com/settings/limits>). When a per-minute limit is hit the controller waits as long as Groq asks and retries, so runs are slower. When a daily limit is used up the run stops cleanly with `LLM API unavailable`. Keep test runs short with `--max-steps`.
- **One request must fit in a minute's token limit**, so on Groq the Report Writer sends less run data and writes a shorter report (`config/settings.py` → `llm.groq`).
- Open models are less reliable at tool use than the demo model: expect more refused calls and more steps without a stated reason. That is a model difference, not a bug — compare with an Anthropic run before tuning prompts.

### Manual pipeline (midpoint check)

The same attack → detect → respond loop, typed by hand in three terminals:

```bash
# Terminal 1 — lab
sudo mn --topo single,3 --switch ovsbr
mininet> h2 python3 -m http.server 80 &
mininet> h3 mkdir -p /run/sshd
mininet> h3 /usr/sbin/sshd
mininet> h3 nc -lk 8080 &

# Terminal 2 — Snort on the attacker's port, with a one-line ICMP test rule
echo 'alert icmp any any -> any any (msg:"LAB ICMP test"; sid:1000001;)' > /tmp/test.rules
sudo snort -c /usr/local/etc/snort/snort.lua -R /tmp/test.rules -i s1-eth1 -A alert_fast

# Terminal 1 — attack
mininet> h1 nmap -sS -p 1-1000 10.0.0.2

# Terminal 3 — respond, then undo
sudo ovs-ofctl add-flow s1 "priority=100,ip,nw_src=10.0.0.1,actions=drop"
sudo ovs-ofctl --strict del-flows s1 "priority=100,ip,nw_src=10.0.0.1"
```

## Results

_TODO: fill in from our final run._

| Metric | Value |
|---|---|
| Detection rate (techniques detected ÷ run) | |
| Mean time to detect | |
| Mean time to respond | |

| Technique | Detected? | Notes |
|---|---|---|
| Ping sweep | | |
| SYN top ports | | |
| Connect scan | | |
| Service version | | |
| Slow SYN | | |
| Fragmented SYN | | |

A complete sample run is in [`logs/sample_run/`](logs/sample_run/).

## Scope and safety

- **Lab only.** The controller refuses any target outside `10.0.0.0/24`, and refuses the attacker itself (`h1`). It enforces this in code; it doesn't rely on the prompt.
- **No raw commands.** Agents pick tools and preset names; the wrappers build the command lines from fixed flag sets.
- **Bounded runs.** There is a cap on tool calls per turn and on steps per run.
- **Human approval.** Anything beyond reconnaissance and in-lab blocking (for example, any exploitation step) pauses for a person to approve at the terminal. The answer and the operator's name are logged.
- **Blocks stay in the lab.** `block_host` only accepts lab sources, and never a target host.
- **No secrets in git.** The API key lives in a gitignored `.env`; only `.env.example` is committed.

## Team

| Member | Role | Branch |
|---|---|---|
| _name_ | R1 — Lab & IDS | `lab-ids` |
| _name_ | R2 — Attack Agent | `attack-agent` |
| _name_ | R3 — Response Agent | `response-agent` |
| _name_ | R4 — Controller & Integration | `controller` |

Contribution details: [CONTRIBUTIONS.md](CONTRIBUTIONS.md). Work goes through pull requests into `dev`; `main` only gets the milestone tags `v-midpoint` and `v-final`.

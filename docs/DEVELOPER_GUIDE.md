# Developer guide — CYB 334 Agentic Network Pen-Testing

> Course project. Runs **only** against our own isolated Mininet lab (10.0.0.0/24 inside one VM), never any other system.

Three LLM agents run the attack → detect → respond loop inside a Mininet lab. The **Attack Agent** picks each recon step from the last result. The **Monitoring Agent** turns Snort 3 alerts into findings. The **Response Agent** rates the findings and blocks the attacker with an OpenFlow drop rule on `s1`. A plain-Python **controller** sits between the agents and the lab. It is the only code that runs a tool. It enforces scope, holds the human approval gate, and logs every decision.

Design docs: `docs/design/framework.md` (why), `docs/design/pseudocode.md` (how; § numbers in every TODO point there). Porting notes from CYB-332: `docs/porting_from_cyb332.md`.

---

## Skeleton status

`pytest -rs` lists every stub still pending. Each spec test skips until its function is written, then runs for real.

| Piece | File | Owner | Status |
|---|---|---|---|
| Settings + scan-type flag table | `config/settings.py` | R4 | ✅ done |
| `load_config` + validation | `config/loader.py` | R4 | ✅ done |
| State: `new_state`, `save_state`, `next_id` | `controller/state.py` | R4 | ✅ done |
| Decision log (JSONL, key redaction) | `controller/log.py` | R4 | ✅ done |
| CLI + `main()` lifecycle + cleanup | `controller/__main__.py`, `run.py` | R4 | ✅ done |
| Preflight checks | `controller/preflight.py` | R4 | ✅ done |
| Tool registry wiring | `controller/execute.py` | R4 | ✅ done |
| LLM client + `ping` | `controller/llm.py` | R4 | ✅ done |
| Topology declaration, service table | `lab/topology.py`, `services.py` | R1 | ✅ declared · start/stop written, not yet tested on the VM |
| `reset_lab.sh` | `lab/` | R1+R4 | ✅ done |
| Snort command line, override + rules drafts | `ids/` | R1 | ⚠️ draft, verify with `-T` · `snort_runner.py` and scan rules written, not yet tested on the VM |
| Tool schemas (generated from flag table) | `agents/*/tools_schema.py` | R2/R3 | ✅ done |
| **Scope guard** | `controller/scope.py` | R4 | ✅ done |
| Approval gate | `controller/approval.py` | R3+R4 | ✅ done |
| Tool-calling loop | `controller/agent_loop.py` | R2+R4 | ✅ done |
| nmap / Scapy wrappers, XML parser | `agents/attack/` | R2 | ✅ done |
| Alert reader, findings, tick | `ids/alerts.py`, `agents/monitoring/` | R1 | ✅ done |
| Rubric, flows, response turn | `agents/response/` | R3 | ✅ done |
| Prompts | `agents/*/prompt.txt` | R2/R3 | ✅ done |
| Metrics, report, sample run | `controller/metrics.py`, `report.py` | R4 | ✅ done |
| Report writer agent (`--llm-report`) | `agents/report/` | R4 | ✅ done |
| Dry-run fakes (`--dry-run`) | `tests/fakes.py` | all | ✅ done |
| Snort pinned version (`snort.pinned_version`) | `config/settings.py` | R1 | ⬜ TODO (needs `snort -V` on the VM) |

**Build order** (Pseudocode §1): scope guard → `execute()` → alert reader + findings (on `tests/samples/`) → lab + Snort runner → nmap/Scapy wrappers → flows → `call_model` + `run_agent_turn` → approval → the three agent turns → `run_cycles` → metrics + report. The first four need no VM and no API key.

---

## Quick start

### On any laptop (no VM, no key)
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -rs          # foundations pass; stubs show as pending
.venv/bin/python -m controller --dry-run
```
The dry run already loads config, creates the run state and log, runs preflight, and tears everything down. It stops with `not implemented yet: …`, which names the next piece to build. Output lands in `logs/<run_id>.jsonl` and `logs/<run_id>_state.json`.

### In the lab VM (Ubuntu 22.04, Setup Guide Steps 1–5)
```bash
python3 -m venv --system-site-packages .venv     # sees apt's mininet + scapy
.venv/bin/pip install -r requirements.txt
cp .env.example .env                             # add the API key + model names
sudo lab/reset_lab.sh                            # clean slate
sudo .venv/bin/python -m controller --check-api  # preflight + one tiny API call
```

### Demo (two terminals, Pseudocode §16.4)
```bash
# 1 — run
sudo lab/reset_lab.sh && sudo .venv/bin/python -m controller --model demo
# 2 — watch
tail -f logs/<run_id>.jsonl
```
Options: `--no-response` (baseline run for the adaptation comparison), `--max-steps N`, `--approval deny`, `--label`, `--save-sample`, `--no-llm-report` (skip the HTML report, which is on by default).

---

## Conventions every module follows

- **Tool handlers:** `handler(cfg, args, state) -> ToolResult`. **Scope checks:** `check(cfg, args, state) -> "ok" | "<reason>"`. Both are wired in `controller/execute.py: REGISTRY` as `"module:function"` strings.
- **Config is read-only** and passed in as `cfg`. No module reads `settings.py` or `.env` directly.
- **Never a shell string.** Every subprocess call takes an argument list. The model chooses scan-type names, and the wrapper owns the flags.
- **Log, don't print:** `from controller.log import log_event; log_event("tool_result", "attack", ...)`.
- **Time:** use `controller.clock.now_iso()` (UTC, milliseconds) for every timestamp.
- **Stubs** raise `NotImplementedError("TODO(Rn): … §x")`. `main()` turns that into a clean stop, so a half-built tree still runs and cleans up.
- **Secrets:** the API key lives only in `.env`, which is gitignored. The log redacts it automatically.

## Repo layout
```
config/        settings.py (all numbers), loader.py (load + validate)        R4
controller/    __main__, run, state, log, clock, scope, approval, execute,
               llm, agent_loop, metrics, report, preflight                   R4 (+R2/R3)
lab/           topology.py, services.py, reset_lab.sh                         R1
ids/           snort.lua, local.rules, snort_runner.py, alerts.py             R1
agents/attack/ prompt.txt, tools_schema.py, nmap_wrapper.py, nmap_xml.py,
               scapy_wrapper.py, agent.py                                     R2
agents/monitoring/ findings.py, labeler.py, tick.py                           R1
agents/response/   prompt.txt, tools_schema.py, rubric.py, flows.py, agent.py R3
tests/         helpers.py (@pending), fakes.py, samples/, test_*.py           all
docs/          state_schema.md                                                R4
logs/          run output (gitignored except logs/sample_run/)
```

## Requirements
_TODO(R4): hypervisor, Ubuntu 22.04, pinned Snort version (`snort -V`), nmap, Mininet, Python 3.10, API key._

## Results
_TODO: metrics from the final run; link to `logs/sample_run/`._

## Scope and safety
- The scope guard (`controller/scope.py`) refuses any address outside `10.0.0.0/24`. It also refuses the attacker as a target, any target as a block source, and anything wider than the lab subnet. It is enforced in code, never in a prompt.
- Hosts have no NAT and no default route. The only traffic that leaves the VM is the controller's HTTPS call to the LLM API.
- Only recon and detection are automated. The intrusive `os_detect` scan and every `request_human_approval` call stop for typed operator approval, and the answer is logged. There is no exploitation tool.

## Team
_Names and roles. See `CONTRIBUTIONS.md`._

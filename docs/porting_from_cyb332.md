# Porting from CYB-332 (multi-agent pen-test pipeline)

This maps what carries over from the CYB-332 project (LangChain + Claude Haiku, Metasploitable 2 in
Docker) into this repo. Short version: **the safety habits and parsing patterns carry over. The control
flow does not.**

## Why the old control flow can't be reused as-is
In CYB-332 the orchestrator asked the LLM for a plan, logged it, and then `run_recon()` ran nmap → whois →
hping3 in a fixed order no matter what the plan said. Track A requires that "at least one agent must
demonstrably make a decision based on prior output (not a hardcoded sequence)." Here, the model's
**tool call is the action**: the Attack Agent picks one tool + scan type per turn from the last result,
and the controller runs exactly that (after checks). That loop lives in `controller/agent_loop.py`.

We also drop LangChain and call the `anthropic` SDK directly. Tool use (structured `tool_use` /
`tool_result` blocks) is the core of this project, and the raw API makes every call easy to log and
explain.

## What maps where

| CYB-332 | CYB-334 home | What changes |
|---|---|---|
| `orchestrator.is_in_scope()` (string allowlist) | `controller/scope.py` | CIDR-based with `ipaddress`; strict parse (no whitespace stripping, no hostnames); separate rules for attack target, sweep target, block source. Enforced in `execute()` for every call, not just at the menu. |
| `report_writer.safe_json_parse()` + fence stripping in `orchestrator` / `vul_anal` | `agents/response/agent.py: parse_decisions`, `agents/monitoring/labeler.py` | Same idea. Strip ``` fences, `json.loads`, fall back safely. New: validate every entry (known finding id, enum values) and retry once. |
| `hping3_tool.run_hping3()` flag interpretation (SA = open, RA = closed, none = filtered/down) | `agents/attack/scapy_wrapper.py: interpret` | Same logic, extended to FIN/Xmas/NULL/ACK probes. One packet per call, sent from inside `h1` with Scapy instead of hping3. Keep the old input checks (int cast, port 1–65535, clamps). |
| `hping3_tool` style: `shutil.which` check, arg list, `timeout=`, structured error dicts | every wrapper; `controller/preflight.py` | Tool-missing checks move to preflight. Every wrapper still returns a structured result or `ToolResult.error(...)` and never raises into the loop. |
| `nmap_tool.run_nmap()` (python-nmap, `-sV -T4`) | `agents/attack/nmap_wrapper.py`, `nmap_xml.py` | nmap must run **inside h1's network namespace**, so python-nmap's `scan()` can't be used. Run `nmap ... -oX file` via `run_in_host`, then parse the XML. The old open-port dict shape (`port, protocol, state, service, version`) is close to the new host record. Optional: python-nmap's `PortScanner().analyse_nmap_xml_scan(xml)` can parse the XML if R2 prefers it to `xml.etree`. Flags come from `SCAN_TYPES`, never from a string. |
| `vul_anal.map_service_to_vul()` rules | (optional) `controller/report.py` | Not part of the loop. Track A rates **scan behavior**, not service risk. It could fill an optional "exposed services" table in the run report. |
| `whois_tool` | dropped | Hosts have no route out and DNS is disabled (`nmap -n`), so whois has nothing to query. |
| `report_writer.generate_report()` (LLM writes the report) | `controller/metrics.py` + `report.py` | The report is now **computed** from state (detection rate, TTD, TTR, per-technique table), so the numbers are reproducible. An LLM-written executive summary could be an optional extra. |
| `logging` → `LLM_log.txt` | `controller/log.py` → `logs/<run_id>.jsonl` | One JSON object per event, with `llm_call` token counts. The API key is redacted automatically. |
| `load_dotenv(".enviro_key")` in every module | `config/loader.py` (once) | `.env` only, read once, passed as `cfg`. Model names come from `.env` (`DEV_MODEL` / `DEMO_MODEL`); the old hard-coded `claude-haiku-4-5-20251001` goes away. |
| `main.py` interactive menu | `python -m controller [flags]` | Non-interactive (one command for the demo). The only prompt left is the human approval gate. |

## Lessons from CYB-332 to keep
- Library or structured output beats scraping raw text. Here that means nmap `-oX` XML and Snort `alert_json`.
- Expect markdown-fenced JSON from the model and always have a fallback.
- Keep keys out of tracked files from the first commit.
- Docker / QEMU NAT got in the way of scanning last time. Mininet in one VM avoids that, and no NAT node is
  also what keeps traffic in the lab.

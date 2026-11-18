**CYB-334 Final Project**

**Track A — Agentic Network Pen-Testing**

Pseudocode & Logic Design Document

Version 2.0 — Every agent, module and script

Deadline: Dec 1, 2026

> **IMPORTANT — Code Policy**
>
> All pseudocode blocks in this document are conceptual descriptions only.
>
> They are written to illustrate logic and structure — NOT to be copied and run.
>
> Your team must write all source code from scratch based on these ideas.
>
> Treat every pseudocode block as a design spec, not an implementation.

# 1. How to Read This Document

This version covers **every file the team will write**: the three agents, each part of the controller, the lab and IDS code, the helper scripts and the tests. Each section names the folder and file it belongs in, who owns it, and what it needs to run. The Framework doc explains \*why\* the system is shaped this way; this doc explains \*how each piece behaves\*, step by step.

### Build order

Build top to bottom. Rows 1–4 need no VM and no API key, so they can be written and tested on any laptop before the lab exists.

| **\#** | **Piece**                         | **File(s)**                               | **Owner** | **VM?**          | **API key?** | **§**  |
|--------|-----------------------------------|-------------------------------------------|-----------|------------------|--------------|--------|
| 1      | Config, state, decision log       | config/, controller/state, controller/log | R4        | No               | No           | 3      |
| 2      | Scope guard                       | controller/scope                          | R4        | No               | No           | 4      |
| 3      | Tool registry + execute()         | controller/execute                        | R4        | No (mocks)       | No           | 6      |
| 4      | Alert reader + findings           | ids/alerts, agents/monitoring/findings    | R1        | No (sample file) | No           | 9, 11  |
| 5      | Lab + target services             | lab/topology, lab/services                | R1        | Yes              | No           | 8      |
| 6      | Snort launcher                    | ids/snort_runner                          | R1        | Yes              | No           | 9      |
| 7      | nmap + Scapy wrappers, XML parser | agents/attack/\*                          | R2        | Parser: No       | No           | 10     |
| 8      | Block / unblock wrappers          | agents/response/flows                     | R3        | Yes              | No           | 12     |
| 9      | LLM client + tool-calling loop    | controller/llm, controller/agent_loop     | R4        | No               | Yes          | 7      |
| 10     | Approval gate                     | controller/approval                       | R3 + R4   | No               | No           | 5      |
| 11     | The three agent turns             | agents/\*/agent                           | R1–R3     | No (mocks)       | Yes          | 10–12  |
| 12     | Main loop + command line          | controller/\_\_main\_\_, controller/run   | R4        | Yes              | Yes          | 13     |
| 13     | Metrics + run report              | controller/metrics, controller/report     | R4        | No (saved state) | No           | 14, 15 |
| 14     | Helper scripts                    | lab/reset_lab.sh, controller/preflight    | R1 + R4   | Yes              | No           | 16     |
| 15     | Tests + fakes                     | tests/                                    | Everyone  | Mostly no        | No           | 17     |

### Conventions used in the blocks

- ← means assign; FOR EACH, IF, REPEAT, WHILE are plain control flow; // starts a comment.

- LOG event (fields) writes one JSONL line to the run's decision log (Section 3.3).

- REFUSE "reason" means: log a refusal event, then return an error result with that reason to the calling agent. A refusal never crashes the run.

- ABORT "reason" means: stop the run cleanly. The finally block in main() still runs cleanup, so the lab is always torn down.

- CONFIG.x is a value from config/settings; state.x is a field in the shared state (Framework doc, Section 3).

- RUN \[a, b, c\] means start a program with an **argument list**, never a single shell string, so nothing can be injected through an argument.

- IN h1 means run the command inside Mininet host h1's network namespace.

> **WHAT THIS DOCUMENT IS NOT**
>
> It is not Python. Function and file names are suggestions; keep them if they help, rename them if you have a better one, but keep the behavior.
>
> Prompt wording, Snort rule text and the exact snort.lua settings are written by the team. Their outlines are in the Framework doc (Sections 5–7).

# 2. Module Map

Where every function in this document lives. The section number on the right is where its pseudocode is.

> **WHERE EACH PIECE LIVES**
>
> CYB_334_Agentic_Network_PEN_Testing/
>
> ├── config/settings lab IPs, limits, timeouts, scan types §3
>
> ├── lab/
>
> │ ├── topology build / start / stop the Mininet network §8
>
> │ ├── services start + health-check the target services §8
>
> │ └── reset_lab.sh clean up after a crashed run §16
>
> ├── ids/
>
> │ ├── snort.lua our overrides (config file, not code) §9
>
> │ ├── local.rules our rules, SIDs 1,000,000 and up §9
>
> │ ├── snort_runner config test, start, stop, health §9
>
> │ └── alerts tail alert_json → alert records §9
>
> ├── agents/
>
> │ ├── attack/ prompt, tool defs, nmap + scapy wrappers,
>
> │ │ nmap XML parser, attack turn §10
>
> │ ├── monitoring/ findings builder, optional labeler, tick §11
>
> │ └── response/ prompt + rubric, flows (block/unblock),
>
> │ response turn, cleanup §12
>
> ├── controller/
>
> │ ├── \_\_main\_\_, run command line + main loop §13
>
> │ ├── state, log shared state, decision log §3
>
> │ ├── scope scope guard §4
>
> │ ├── approval human approval gate §5
>
> │ ├── execute tool registry + the one tool gate §6
>
> │ ├── llm, agent_loop API client + tool-calling loop §7
>
> │ ├── metrics, report numbers + markdown run report §14-15
>
> │ └── preflight environment checks before a run §16
>
> └── tests/ fakes, sample files, test list §17

# 3. Foundations — Config, State, Decision Log

## 3.1 config/settings (R4)

Every number the code depends on lives here, so tuning never means editing logic. Values below are starting points.

| **Key**                                         | **Starting value**                              | **Used by**                                    |
|-------------------------------------------------|-------------------------------------------------|------------------------------------------------|
| lab.cidr / lab.attacker / lab.targets           | 10.0.0.0/24 / 10.0.0.1 / \[10.0.0.2, 10.0.0.3\] | Scope guard, lab, response                     |
| lab.switch / lab.ids_port                       | s1 / s1-eth1                                    | Flows, Snort                                   |
| limits.max_steps                                | 25 attack steps per run                         | Main loop                                      |
| limits.max_tool_calls_per_turn                  | 3 (Attack Agent: 1 tool per response)           | Agent loop                                     |
| limits.max_llm_calls_per_turn                   | 6                                               | Agent loop (stops a model that never finishes) |
| limits.max_tokens_per_run                       | e.g. 400,000 input + output                     | LLM client                                     |
| timeouts.tool_s / timeouts.slow_scan_s          | 120 s / 600 s                                   | execute()                                      |
| timeouts.snort_flush_s                          | 3 s                                             | Main loop                                      |
| findings.group_window_s / findings.link_slack_s | 10 s / 30 s                                     | Monitoring                                     |
| approval.intrusive_scan_types                   | \[os_detect\]                                   | Approval gate                                  |
| approval.timeout_s                              | 120 s                                           | Approval gate                                  |
| models.dev / models.demo                        | from .env: DEV_MODEL / DEMO_MODEL               | LLM client                                     |
| scan_types                                      | table in Section 10.2                           | Attack wrappers                                |

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION load_config(cli_args):
>
> cfg ← READ config/settings
>
> env ← READ .env // ANTHROPIC_API_KEY, DEV_MODEL, DEMO_MODEL
>
> OVERLAY cli_args onto cfg // --max-steps, --model, --no-response, ...
>
> cfg.model ← env.DEMO_MODEL IF cli_args.model = demo ELSE env.DEV_MODEL
>
> // fail fast on a bad config, before anything starts
>
> CHECK lab.cidr parses as an IPv4 network
>
> CHECK attacker and every target are inside lab.cidr
>
> CHECK attacker is not in targets
>
> CHECK cfg.model is not empty
>
> CHECK env.ANTHROPIC_API_KEY is not empty (skip IF --dry-run)
>
> CHECK every scan type has flags and a timeout
>
> IF any CHECK fails: ABORT "config error: \<which check\>"
>
> RETURN cfg as read-only

## 3.2 controller/state (R4)

One object per run, saved after every step. Agents never write to it directly; they return results and the controller records them.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION new_state(cfg):
>
> state ← {
>
> run_id: now formatted as YYYY-MM-DDTHH-MM-SS,
>
> scope: { allowed_cidr, attacker, targets } from cfg.lab,
>
> limits: cfg.limits,
>
> attack: { steps: \[\], known_hosts: \[\] },
>
> findings: \[\], responses: \[\], metrics: {},
>
> active_blocks: {}, // src_ip → { applied_at, finding_ids }
>
> counters: { steps: 0, tool_calls: 0, refusals: 0,
>
> tokens_in: 0, tokens_out: 0 },
>
> flags: { response_enabled, model, approval_mode }
>
> }
>
> MAKE folder logs/\<run_id\>/ // raw nmap XML + Snort output go here
>
> RETURN state
>
> FUNCTION save_state(state):
>
> WRITE state as JSON to logs/\<run_id\>\_state.json.tmp
>
> RENAME the .tmp file over logs/\<run_id\>\_state.json
>
> // rename is atomic: a crash never leaves a half-written state file
>
> FUNCTION next_id(prefix, list): // F-001, F-002 ... / R-001 ...
>
> RETURN prefix + "-" + (length of list + 1) padded to 3 digits
>
> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION summary_for(agent, state):
>
> // what each agent sees — small on purpose, to keep token use flat
>
> IF agent = attack:
>
> RETURN { scope targets, known_hosts,
>
> last 3 steps as (tool, args, outcome, short result),
>
> steps_left ← limits.max_steps − counters.steps,
>
> warnings (e.g. "you repeated the same step twice") }
>
> IF agent = monitoring:
>
> RETURN { the new findings without labels }
>
> IF agent = response:
>
> RETURN { new findings, active_blocks,
>
> last 5 responses, scope.attacker, scope.targets }
>
> text ← summary as compact JSON
>
> WHILE length of text \> 4,000 characters:
>
> DROP the oldest step or response from the summary
>
> RETURN text

## 3.3 controller/log (R4)

The decision log is our evidence for grading. It must never be the reason a run crashes.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION open_log(run_id):
>
> file ← OPEN logs/\<run_id\>.jsonl for appending, flushed after every line
>
> FUNCTION log_event(event, agent, fields):
>
> line ← { time: now as ISO with milliseconds, run_id, agent, event }
>
> ADD fields to line
>
> FOR EACH value in line:
>
> IF value contains the API key: REPLACE it with "\[redacted\]"
>
> WRITE line as one JSON line; FLUSH
>
> ON write error: PRINT a warning to the terminal and carry on

| **Event**                  | **Logged when**                     | **Extra fields**                                                |
|----------------------------|-------------------------------------|-----------------------------------------------------------------|
| run_start                  | Run begins                          | flags, model, git commit of our repo, config summary            |
| lab_up / lab_down          | Mininet started / stopped           | hosts, services health table                                    |
| snort_up / snort_down      | Snort started / stopped / restarted | pid, interface, reason                                          |
| llm_call                   | Every API request                   | model, tokens in/out, stop reason, retries                      |
| tool_request / tool_result | Tool asked for / finished           | tool, args / summary, raw file, duration                        |
| refusal                    | Controller blocks a request         | tool, args, reason                                              |
| approval                   | Human gate fires                    | action, answer, operator name, wait time                        |
| alerts                     | Monitoring tick read new alerts     | count, malformed count                                          |
| finding                    | A finding is created                | id, src, dst, sids, linked step                                 |
| decision                   | An agent ends its turn              | final text or parsed decision, reason                           |
| block_truth                | After every attack step             | whether a block was really active (ground truth for Section 14) |
| cleanup                    | End of run                          | flows removed, processes stopped                                |
| error                      | Anything unexpected                 | where, message                                                  |
| run_end                    | Run finishes                        | stop reason, metrics                                            |

# 4. Scope Guard — controller/scope (R4)

The single most important safety function. Every tool call that names an address goes through it, and it is enforced in code, not in a prompt. Test it before anything else exists.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION parse_ipv4(text):
>
> IF text is not exactly four dot-separated numbers 0–255: RETURN null
>
> RETURN the address // "h2", "10.0.0.0/24", "" all → null
>
> FUNCTION in_scope(ip, state):
>
> addr ← parse_ipv4(ip)
>
> RETURN addr ≠ null AND addr is inside state.scope.allowed_cidr
>
> FUNCTION valid_attack_target(ip, state):
>
> RETURN in_scope(ip, state) AND ip ≠ state.scope.attacker
>
> FUNCTION valid_sweep_target(text, state):
>
> // ping_sweep may name the whole lab subnet, nothing wider
>
> RETURN text = state.scope.allowed_cidr OR valid_attack_target(text)
>
> FUNCTION valid_block_source(ip, state):
>
> RETURN in_scope(ip, state) AND ip NOT IN state.scope.targets
>
> FUNCTION valid_ports(ports):
>
> RETURN ports is a list of 1–20 whole numbers, each 1–65535

### Test cases to write first

| **Input**                                            | **Expected**                               |
|------------------------------------------------------|--------------------------------------------|
| 10.0.0.2, 10.0.0.3 (targets)                         | valid_attack_target → true                 |
| 10.0.0.1 (the attacker itself)                       | valid_attack_target → false                |
| 10.0.1.5, 192.168.1.1, 8.8.8.8                       | in_scope → false                           |
| "h2", "", "10.0.0.256", "10.0.0.2 " (trailing space) | in_scope → false                           |
| "10.0.0.0/24" as a ping_sweep target                 | valid_sweep_target → true                  |
| "10.0.0.0/16" or "0.0.0.0/0" as a sweep target       | valid_sweep_target → false                 |
| 10.0.0.3 as a block source                           | valid_block_source → false (it's a target) |
| ports \[80, 22\] / \[0\] / \[70000\] / 21 ports      | true / false / false / false               |

# 5. Human Approval Gate — controller/approval (R3 + R4)

Track A requires explicit, logged human approval before anything beyond reconnaissance. We have no exploitation tool, so we make the gate concrete: the intrusive os_detect scan type needs approval, and any agent can ask through request_human_approval. Show it firing once in the demo.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION needs_approval(tool, args):
>
> IF tool = nmap_scan AND args.scan_type IN
>
> CONFIG.approval.intrusive_scan_types: RETURN true
>
> IF tool = request_human_approval: RETURN true
>
> RETURN false // recon scans and in-lab blocks run automatically
>
> FUNCTION ask_operator(action, justification, state):
>
> IF state.flags.approval_mode = deny: // unattended or test runs
>
> LOG approval (action, answer: no, operator: "auto-deny")
>
> RETURN { approved: false, by: "auto-deny" }
>
> PRINT a banner: action, justification, which agent asked
>
> answer ← READ "Approve? (yes/no)" WITH timeout CONFIG.approval.timeout_s
>
> IF timed out OR answer is not exactly yes: approved ← false
>
> ELSE:
>
> name ← READ "Your name:" (repeat until not empty)
>
> approved ← true
>
> LOG approval (action, justification, answer, name, seconds waited)
>
> RETURN { approved, by: "human:" + name IF approved ELSE null }
>
> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION handle_request_human_approval(agent, args, state):
>
> // the tool itself only asks; it performs nothing
>
> result ← ask_operator(args.action, args.justification, state)
>
> APPEND { agent, action, approved, by, time } to state.approvals
>
> RETURN result // the agent decides what to do with a yes or a no
>
> **RULES**
>
> Nothing is ever approved by default. A timeout or any answer other than yes is a no.
>
> The approval is for one action, one time. It never carries over to a later step.

# 6. Tool Registry & execute() — controller/execute (R4)

The one gate every tool call passes through. Agents never call a wrapper directly; the registry decides which agent may use which tool.

| **Tool**               | **Handler (file)**   | **Allowed agents** | **Checks before running**                                           | **Timeout**           |
|------------------------|----------------------|--------------------|---------------------------------------------------------------------|-----------------------|
| nmap_scan              | attack/nmap_wrapper  | attack             | valid target, scan type on list, valid ports, approval if intrusive | tool_s or slow_scan_s |
| scapy_probe            | attack/scapy_wrapper | attack             | valid target, probe type on list, one port                          | 10 s                  |
| block_host             | response/flows       | response           | valid_block_source                                                  | 15 s                  |
| unblock_host           | response/flows       | response           | valid_block_source, block exists                                    | 15 s                  |
| request_human_approval | controller/approval  | all                | action and justification not empty                                  | approval timeout      |
| get_state_summary      | controller/state     | all                | none (read-only)                                                    | —                     |

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION execute(agent, request, state):
>
> LOG tool_request (agent, request.tool, request.args)
>
> tool ← REGISTRY\[request.tool\] // missing → REFUSE "no such tool"
>
> IF agent NOT IN tool.allowed_agents: REFUSE "tool not allowed for you"
>
> errors ← CHECK request.args against tool.input_schema
>
> (required fields, types, allowed values)
>
> IF errors: REFUSE "bad arguments: " + errors
>
> reason ← tool.scope_check(request.args, state) // Section 4 functions
>
> IF reason ≠ ok: REFUSE reason
>
> IF state.counters.tool_calls ≥ limits.max_steps × 3:
>
> REFUSE "run-wide tool budget used up"
>
> IF needs_approval(request.tool, request.args)
>
> AND request.tool ≠ request_human_approval:
>
> ok ← ask_operator(describe(request), "agent request", state)
>
> IF NOT ok.approved: REFUSE "denied by operator"
>
> state.counters.tool_calls ← state.counters.tool_calls + 1
>
> start ← now
>
> TRY: result ← tool.handler(request.args, state) WITH tool.timeout
>
> ON timeout: result ← error "timed out after \<n\> s"
>
> ON exception: result ← error "tool failed: \<message\>"; LOG error
>
> LOG tool_result (agent, tool, result.summary, result.raw_file,
>
> duration ← now − start)
>
> RETURN result // the agent sees result.summary, never raw output
>
> **WHERE REFUSALS GO**
>
> A refusal is returned to the model as a normal tool result marked as an error, with the reason. The model usually adapts (picks a valid target, a different scan). That adaptation is itself loggable agentic behavior, and counters.refusals goes into the report.

# 7. LLM Client & Tool-Calling Loop (R4)

## 7.1 controller/llm — one API call, with retries and a budget

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION call_model(system_prompt, tools, messages, state):
>
> IF state.counters.tokens_in + tokens_out ≥ limits.max_tokens_per_run:
>
> RAISE BudgetExceeded
>
> FOR attempt = 1 .. 3:
>
> TRY:
>
> response ← SEND to the LLM API (Anthropic Messages API) WITH
>
> model ← state.flags.model, system_prompt, tools, messages,
>
> max output tokens ← 1,024
>
> ADD response token counts to state.counters
>
> LOG llm_call (agent, model, tokens in/out, stop reason, attempt)
>
> RETURN response
>
> ON rate-limited OR overloaded OR network timeout:
>
> WAIT 2^attempt seconds (2, 4, 8); try again
>
> ON invalid API key OR bad request:
>
> LOG error; RAISE Fatal // retrying won't help
>
> LOG error "LLM unavailable after 3 attempts"; RAISE LLMUnavailable

## 7.2 controller/agent_loop — shared by all three agents

The model answers with text (it is done for this turn) or with tool requests; we run each request through execute() and send back matching tool results with the same ids.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION run_agent_turn(agent, task_text, state, one_tool_per_reply):
>
> messages ← \[ user: task_text + "\n\nSTATE:\n" + summary_for(agent) \]
>
> llm_calls ← 0; turn ← { reason: null, calls: \[\], count: 0 }
>
> REPEAT:
>
> llm_calls ← llm_calls + 1
>
> IF llm_calls \> limits.max_llm_calls_per_turn:
>
> LOG error "turn did not finish"; RETURN turn (final_text null)
>
> response ← call_model(agent.system_prompt, agent.tools, messages)
>
> APPEND response to messages as the assistant's message
>
> IF turn.reason = null:
>
> turn.reason ← text the model wrote before its first tool request
>
> requests ← tool requests in response
>
> IF requests is empty:
>
> turn.final_text ← the response text
>
> LOG decision (agent, final_text, reason)
>
> RETURN turn
>
> IF response stopped because it hit the output limit:
>
> APPEND user: "Your reply was cut off. Be shorter."; CONTINUE
>
> results ← run_requests(agent, requests, state,
>
> one_tool_per_reply, turn)
>
> APPEND one user message holding all results to messages
>
> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION run_requests(agent, requests, state, one_tool_per_reply, turn):
>
> results ← \[\]
>
> FOR EACH request IN requests, in order:
>
> IF one_tool_per_reply AND request is not the first one:
>
> result ← error "one tool per turn — this call was not run"
>
> ELSE IF turn.count ≥ limits.max_tool_calls_per_turn:
>
> result ← error "tool budget for this turn used up —
>
> give your final answer now"
>
> ELSE:
>
> turn.count ← turn.count + 1
>
> result ← execute(agent, request, state)
>
> APPEND (request, result) to turn.calls
>
> APPEND tool_result { id: request.id, content: result.summary,
>
> is_error: result is an error } to results
>
> RETURN results

### Notes for whoever owns this

- The model's tool requests arrive as structured JSON with an id. Every request must get exactly one result with the same id, even refused or skipped ones, or the next API call fails.

- Send summary_for(agent), never the full state or log. The summary cap in Section 3.2 is what keeps cost flat over a 25-step run.

- Keep the model name in one config value: the cheaper dev model while building, the stronger demo model for the recorded and live demo.

- The reason captured here becomes attack.steps\[\].reason — the main evidence that the agent is deciding from prior output.

# 8. Lab — lab/topology and lab/services (R1)

One switch, three hosts, no route to anything outside. Mininet needs root, so this code runs inside the controller process started with sudo.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION start_lab(cfg):
>
> CLEAN leftovers from an earlier run (same as \`mn -c\`)
>
> net ← NEW Mininet network:
>
> switch s1 as an Open vSwitch standalone bridge (no controller)
>
> h1 ← host 10.0.0.1/24 (attacker)
>
> h2 ← host 10.0.0.2/24 (web target)
>
> h3 ← host 10.0.0.3/24 (ssh + extra listener target)
>
> links h1–s1 (becomes s1-eth1), h2–s1 (s1-eth2), h3–s1 (s1-eth3)
>
> NO NAT, NO default route on any host
>
> START net
>
> WAIT until all three switch ports report up (max 10 s)
>
> loss ← PING every host from every host once
>
> IF loss \> 0 %: ABORT "lab not healthy: \<pairs that failed\>"
>
> CHECK the interface name for h1's link is CONFIG.lab.ids_port
>
> LOG lab_up (hosts, ports)
>
> RETURN net
>
> FUNCTION stop_lab(net):
>
> stop_services(net); STOP net; CLEAN leftovers
>
> LOG lab_down
>
> **PSEUDOCODE — design spec, not Python**
>
> SERVICES ← \[ { host: h2, port: 80, start: tiny HTTP server, static page },
>
> { host: h3, port: 22, start: sshd (make /run/sshd first) },
>
> { host: h3, port: 8080, start: TCP listener that stays open } \]
>
> FUNCTION start_services(net):
>
> FOR EACH service IN SERVICES:
>
> START service.start IN service.host in the background
>
> REMEMBER its process id for stop_services
>
> RETURN health_check(net)
>
> FUNCTION health_check(net):
>
> table ← \[\]
>
> FOR EACH service IN SERVICES:
>
> ok ← TCP connect IN h1 to service.host IP : service.port, 5 s limit
>
> APPEND (service, ok) to table
>
> IF any not ok: ABORT "service down: \<which\>"
>
> RETURN table
>
> FUNCTION stop_services(net):
>
> FOR EACH remembered process: STOP it (polite first, then force)
>
> **WHY THE HEALTH CHECK RUNS FROM h1**
>
> It proves the attacker can actually reach every service before the first scan. Without it, a dead sshd looks like "Snort missed the scan" in the results.

# 9. IDS — ids/ (R1)

## 9.1 snort.lua and local.rules (configuration, not pseudocode)

| **File**        | **Must contain**                                                                                                                                                                                                                 | **How we check it**         |
|-----------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------|
| ids/snort.lua   | Our overrides on top of the stock config: alert_json logger to a file with fields timestamp, src_addr, src_port, dst_addr, dst_port, proto, gid, sid, rev, msg, priority; the port_scan inspector on; an include for local.rules | config_test() below         |
| ids/local.rules | One or more rules per Attack Agent technique (detection plan: Framework §6.2). Our SIDs start at 1,000,000. Each rule's msg starts with LAB so our alerts are easy to tell apart.                                                | Live smoke test, Section 17 |

## 9.2 ids/snort_runner

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION config_test():
>
> out ← RUN \[snort, -c, CONFIG.snort.config, -T\] (30 s limit)
>
> IF exit code ≠ 0: ABORT "snort config error: \<last 20 lines of out\>"
>
> FUNCTION start_snort(run_dir):
>
> proc ← START \[snort, -c, CONFIG.snort.config, -i, CONFIG.lab.ids_port,
>
> -l, run_dir\] in the background, output to run_dir/snort.log
>
> WAIT until snort.log says packet processing started (max 15 s)
>
> IF it never does OR proc exited: ABORT "snort did not start"
>
> LOG snort_up (pid, interface)
>
> RETURN proc
>
> FUNCTION snort_alive(proc): RETURN proc has not exited
>
> FUNCTION stop_snort(proc):
>
> SEND interrupt to proc; WAIT up to 5 s // lets it flush alerts
>
> IF still running: FORCE stop
>
> LOG snort_down

## 9.3 ids/alerts — reading alert_json safely

Snort appends one JSON object per line while we read the same file, so the reader must cope with half-written lines and a file that does not exist yet.

> **PSEUDOCODE — design spec, not Python**
>
> OBJECT AlertReader { path ← run_dir/alert_json.txt, offset ← 0,
>
> leftover ← "", malformed ← 0 }
>
> FUNCTION read_new(reader, state):
>
> IF reader.path does not exist: RETURN \[\]
>
> IF file size \< reader.offset: reader.offset ← 0 // file restarted
>
> chunk ← READ from reader.offset to the end
>
> reader.offset ← reader.offset + size of chunk
>
> text ← reader.leftover + chunk
>
> lines ← SPLIT text on newlines
>
> reader.leftover ← last element IF text does not end in a newline
>
> ELSE "" // keep a half line for next time
>
> alerts ← \[\]
>
> FOR EACH complete line:
>
> TRY: raw ← PARSE JSON
>
> ON failure: reader.malformed ← reader.malformed + 1; CONTINUE
>
> alert ← { time: raw.timestamp as ISO, src: raw.src_addr,
>
> dst: raw.dst_addr, dst_port: raw.dst_port,
>
> proto: raw.proto, gid: raw.gid, sid: raw.sid,
>
> msg: raw.msg }
>
> IF in_scope(alert.src) AND in_scope(alert.dst): APPEND alert
>
> RETURN alerts

# 10. Attack Agent — agents/attack/ (R2)

The main proof that the system is agentic. Each turn the agent reads what the last scan found and what happened to it, then picks exactly one next step and says why.

## 10.1 Tool definitions sent to the model

> **DATA SHAPE — description, not code**
>
> nmap_scan:
>
> description: one paragraph — what each scan_type is for, that only lab
>
> IPs are valid, that results come back as a summary
>
> input: { target: string, one lab IP (or the lab subnet for ping_sweep),
>
> scan_type: one of ping_sweep \| syn_top_ports \| connect_scan \|
>
> service_version \| slow_syn \| fragmented_syn \|
>
> os_detect,
>
> ports: optional list of 1–20 port numbers }
>
> scapy_probe:
>
> input: { target: one lab IP, probe_type: syn \| fin \| xmas \| null \| ack,
>
> port: one port number }
>
> get_state_summary: input: {}
>
> request_human_approval: input: { action: string, justification: string }

## 10.2 Scan types (agents/attack/nmap_wrapper)

| **scan_type**   | **nmap flags (owned by the wrapper)** | **Needs ports?** | **Approval?** | **Timeout** |
|-----------------|---------------------------------------|------------------|---------------|-------------|
| ping_sweep      | -sn                                   | No               | No            | tool_s      |
| syn_top_ports   | -sS --top-ports 100                   | No               | No            | tool_s      |
| connect_scan    | -sT -p \<ports or top 100\>           | Optional         | No            | tool_s      |
| service_version | -sV -p \<ports\>                      | Yes              | No            | tool_s      |
| slow_syn        | -sS -T1 -p \<ports\>                  | Yes              | No            | slow_scan_s |
| fragmented_syn  | -sS -f -p \<ports\>                   | Yes              | No            | tool_s      |
| os_detect       | -O                                    | No               | **Yes**       | tool_s      |

Every scan also gets -n (no DNS lookups, so nmap never tries to leave the lab) and -oX \<file\> (XML output for the parser).

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION nmap_scan(args, state):
>
> type ← SCAN_TYPES\[args.scan_type\]
>
> IF type.needs_ports AND args.ports missing:
>
> RETURN error "\<scan_type\> needs ports — use ports you already found"
>
> step ← start_step(state, "nmap_scan", args) // Section 10.5
>
> xml_file ← logs/\<run_id\>/step\_\<step.n\>.xml
>
> argv ← \[nmap, -n\] + type.flags
>
> \+ \[-p, ports joined by commas\] IF ports given
>
> \+ \[-oX, xml_file, args.target\]
>
> out ← RUN argv IN h1 WITH type.timeout
>
> IF timed out: RETURN finish_step(step, error "scan timed out")
>
> hosts ← parse_nmap_xml(xml_file) // Section 10.3; error → finish error
>
> outcome ← infer_outcome(args, hosts, state) // Section 10.4
>
> merge_hosts(state.attack.known_hosts, hosts)
>
> summary ← { hosts: ip, up/down, open ports with service + version,
>
> filtered port count, outcome }
>
> RETURN finish_step(step, summary, outcome, raw_file ← xml_file)

## 10.3 agents/attack/nmap_xml — parser

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION parse_nmap_xml(path):
>
> doc ← PARSE XML at path // failure → RAISE ParseError
>
> hosts ← \[\]
>
> FOR EACH \<host\> element in doc:
>
> ip ← the address element with type ipv4
>
> status ← the status element's state (up \| down)
>
> ports ← \[\]
>
> FOR EACH \<port\> under \<ports\>:
>
> APPEND { port: portid, proto: protocol,
>
> state: open \| closed \| filtered \| open\|filtered,
>
> service: service name or null,
>
> version: product + version, or null } to ports
>
> APPEND { ip, status, ports } to hosts
>
> IF the scan's run-stats say hosts were scanned but none listed:
>
> // nmap omits down hosts unless asked; record them as down
>
> ADD { ip: target, status: down, ports: \[\] }
>
> RETURN hosts
>
> FUNCTION merge_hosts(known, hosts):
>
> FOR EACH h IN hosts:
>
> entry ← known entry with h.ip, or a new one
>
> FOR EACH open port in h: add it or update its service + version
>
> // never delete ports already known: a scan that now finds
>
> // nothing is the block signal, not proof the port closed

## 10.4 Inferring "blocked"

The outcome field is what the agent reads next turn. Setting it from what the scan \*saw\* — not from the controller's private knowledge — is what makes the adaptation genuine.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION infer_outcome(args, hosts, state):
>
> before ← known_hosts entry for args.target (or every known host for
>
> a ping_sweep)
>
> IF before = none: RETURN ok // nothing to compare
>
> now ← hosts entry for args.target
>
> IF args.scan_type = ping_sweep
>
> AND a host that was up before is missing or down now:
>
> RETURN blocked
>
> IF before had open ports AND (now is down
>
> OR every port asked about is filtered or has no reply):
>
> RETURN blocked
>
> RETURN ok
>
> // for the report only — the agent never sees this
>
> AFTER every attack step:
>
> LOG block_truth (step, block_active ← attacker IN state.active_blocks,
>
> inferred ← outcome)

## 10.5 agents/attack/scapy_wrapper

> **PSEUDOCODE — design spec, not Python**
>
> PROBE_FLAGS ← { syn: S, fin: F, xmas: FPU, null: none, ack: A }
>
> FUNCTION scapy_probe(args, state):
>
> step ← start_step(state, "scapy_probe", args)
>
> reply ← IN h1: SEND one TCP packet to args.target : args.port
>
> with flags PROBE_FLAGS\[args.probe_type\], WAIT up to 2 s
>
> meaning ← interpret(args.probe_type, reply)
>
> RETURN finish_step(step, { reply flags or "no reply", meaning })
>
> FUNCTION interpret(probe_type, reply):
>
> IF probe_type = syn: SYN/ACK → open; RST → closed; none → filtered
>
> IF probe_type IN {fin, xmas, null}:
>
> RST → closed; none → open or filtered
>
> IF probe_type = ack: RST → unfiltered; none → filtered
>
> FUNCTION start_step(state, tool, args):
>
> n ← state.counters.steps + 1; state.counters.steps ← n
>
> step ← { step: n, tool, args, reason: null, started_at: now }
>
> APPEND step to state.attack.steps; RETURN step
>
> FUNCTION finish_step(step, summary, outcome ← ok, raw_file ← null):
>
> step.result_summary ← summary; step.outcome ← outcome or error
>
> step.ended_at ← now; RETURN { summary, raw_file }

## 10.6 agents/attack/agent — one attack turn

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION attack_turn(state):
>
> task ← "Choose the next reconnaissance step. Say why in one sentence,
>
> then call exactly one tool. If you are finished, reply with
>
> DONE and a one-sentence summary instead."
>
> turn ← run_agent_turn(attack, task, state, one_tool_per_reply ← true)
>
> IF turn.calls is empty:
>
> RETURN { done: true, why: turn.final_text }
>
> IF the first call was refused (no step was created):
>
> RETURN { done: false, step: null } // the cycle still counts
>
> step ← the step created by the first call
>
> step.reason ← turn.reason OR "(no reason given)"
>
> // loop guard: the same tool + args three times in a row
>
> IF last 3 steps have identical tool and args:
>
> ADD warning to the next summary: "You repeated the same step
>
> three times; pick something different or finish."
>
> IF it happens again on the next step:
>
> RETURN { done: true, why: "stopped: repeating itself" }
>
> RETURN { done: false, step }

# 11. Monitoring Agent — agents/monitoring/ (R1)

Mostly plain code: alerts become findings, and each finding is linked to the attack step that caused it. The LLM label is optional polish added last.

> **PSEUDOCODE — design spec, not Python**
>
> OPEN_GROUPS ← {} // (src, dst, sid) → finding still collecting alerts
>
> FUNCTION build_findings(alerts, state):
>
> new ← \[\]
>
> FOR EACH alert IN alerts, oldest first:
>
> key ← (alert.src, alert.dst, alert.sid)
>
> g ← OPEN_GROUPS\[key\]
>
> IF g exists AND alert.time − g.last_seen ≤ CONFIG.group_window_s:
>
> g.alert_count ← g.alert_count + 1; g.last_seen ← alert.time
>
> ELSE:
>
> g ← { id: next_id("F", state.findings), src, dst,
>
> snort_sids: \[alert.sid\], msg: alert.msg,
>
> first_seen: alert.time, last_seen: alert.time,
>
> alert_count: 1, label: null }
>
> g.linked_attack_step ← link_to_step(g, state)
>
> OPEN_GROUPS\[key\] ← g; APPEND g to new
>
> APPEND g to state.findings; LOG finding (g)
>
> RETURN new // only brand-new findings go to the Response Agent
>
> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION link_to_step(finding, state):
>
> candidates ← attack steps where
>
> (step.args.target = finding.dst
>
> OR step is a ping_sweep whose subnet contains finding.dst)
>
> AND step.started_at ≤ finding.first_seen
>
> AND finding.first_seen ≤ (step.ended_at or now)
>
> \+ CONFIG.link_slack_s
>
> IF candidates is empty: RETURN null // "unexplained alert"
>
> RETURN the step number of the latest candidate
>
> FUNCTION label_findings(findings, state): // optional, LLM
>
> IF labeling is off OR findings is empty: use alert msg as label; RETURN
>
> ASK the model ONCE for all findings: "Give each finding a label of
>
> at most 8 words, as JSON { id: label }" (no tools offered)
>
> FOR EACH finding:
>
> label ← reply\[finding.id\] IF it is a short string ELSE finding.msg
>
> FUNCTION monitoring_tick(reader, state):
>
> alerts ← read_new(reader, state)
>
> LOG alerts (count, malformed ← reader.malformed)
>
> new ← build_findings(alerts, state); label_findings(new, state)
>
> RETURN new

# 12. Response Agent — agents/response/ (R3)

Reads new findings, rates each against the rubric, and picks the least drastic action that fits. Blocks are real Open vSwitch drop flows on s1.

## 12.1 Rubric check in code (agents/response/rubric)

The rubric lives in the prompt (Framework §7.1). The same rubric in code gives an expected severity, so the report can show where the model agreed or disagreed with it.

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION rubric_severity(finding, state):
>
> hosts_hit ← distinct dst of findings from the same src in the last 60 s
>
> IF hosts_hit ≥ 2 OR finding's linked step is service_version
>
> or os_detect run after an earlier scan: RETURN high
>
> IF finding's sid is a port-scan or scan rule: RETURN medium
>
> RETURN low // e.g. ICMP only, a handful of probes

## 12.2 agents/response/flows — block and unblock

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION block_host(args, state):
>
> IF args.src_ip IN state.active_blocks:
>
> RETURN { ok, summary: "already blocked" } // idempotent
>
> RUN \[ovs-ofctl, add-flow, s1,
>
> "priority=100,ip,nw_src=" + args.src_ip + ",actions=drop"\]
>
> flows ← RUN \[ovs-ofctl, dump-flows, s1\]
>
> IF no flow in flows has priority=100, nw_src=src_ip and action drop:
>
> RETURN error "flow not installed"
>
> state.active_blocks\[src_ip\] ← { applied_at: now, reason: args.reason }
>
> RETURN { ok, summary: "blocked \<src_ip\> on s1" }
>
> FUNCTION unblock_host(args, state):
>
> IF args.src_ip NOT IN state.active_blocks: RETURN error "not blocked"
>
> RUN \[ovs-ofctl, --strict, del-flows, s1,
>
> "priority=100,ip,nw_src=" + args.src_ip\]
>
> CHECK the flow is gone from dump-flows
>
> REMOVE src_ip from state.active_blocks
>
> RETURN { ok, summary: "unblocked \<src_ip\>" }

## 12.3 agents/response/agent — one response turn

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION response_turn(new_findings, state):
>
> task ← "New findings are below. Rate each with the rubric and act.
>
> Use block_host only for lab sources, never a target.
>
> End with a JSON list, one entry per finding:
>
> \[{finding_id, severity, action, reason}\]"
>
> turn ← run_agent_turn(response, task + new_findings, state,
>
> one_tool_per_reply ← false)
>
> decisions ← parse_decisions(turn.final_text)
>
> IF decisions = null: // one retry
>
> turn ← continue the same conversation with "That was not valid
>
> JSON. Reply with only the JSON list."
>
> decisions ← parse_decisions(turn.final_text) OR \[\]
>
> FOR EACH finding IN new_findings:
>
> d ← decision for finding.id, or { severity: rubric_severity,
>
> action: monitor, reason: "no decision returned" }
>
> record_response(finding, d, turn, state)
>
> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION parse_decisions(text):
>
> STRIP code fences; PARSE JSON // failure → RETURN null
>
> KEEP entries whose finding_id is one of the new findings,
>
> severity IN {low, medium, high},
>
> action IN {none, monitor, block_host, unblock_host}
>
> RETURN kept entries
>
> FUNCTION record_response(finding, d, turn, state):
>
> r ← { id: next_id("R", state.responses), finding_id: finding.id,
>
> severity: d.severity, action: d.action, reason: d.reason,
>
> rubric_severity: rubric_severity(finding, state),
>
> approved_by: "auto", applied_at: null }
>
> IF d.action = block_host:
>
> call ← a successful block_host in turn.calls for finding.src
>
> IF call exists: r.applied_at ← its time
>
> ELSE IF finding.src IN state.active_blocks:
>
> r.applied_at ← that block's applied_at
>
> ELSE: r.action ← "block_host (not applied)"; LOG error mismatch
>
> IF r.severity ≠ r.rubric_severity: LOG decision ("rubric disagreement")
>
> APPEND r to state.responses
>
> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION cleanup_flows(state): // end of every run, even a crash
>
> FOR EACH src_ip IN state.active_blocks: unblock_host({ src_ip })
>
> // safety net: anything at priority 100 we lost track of
>
> RUN \[ovs-ofctl, --strict, del-flows, s1, "priority=100,ip"\] for
>
> each remaining priority-100 flow listed by dump-flows
>
> LOG cleanup (flows removed)

# 13. Controller — Command Line & Main Loop (R4)

## 13.1 controller/\_\_main\_\_ — command-line options

| **Option**           | **Default** | **What it does**                                                                                                                                  |
|----------------------|-------------|---------------------------------------------------------------------------------------------------------------------------------------------------|
| --model dev\|demo    | dev         | Picks DEV_MODEL or DEMO_MODEL from .env                                                                                                           |
| --max-steps N        | 25          | Overrides limits.max_steps                                                                                                                        |
| --no-response        | off         | Response Agent off: alerts are recorded but nothing is blocked. Run once with and once without to prove the Attack Agent adapts (Framework §5.2). |
| --approval ask\|deny | ask         | deny auto-refuses every approval, for unattended or test runs                                                                                     |
| --label              | off         | Turns on the optional LLM labeler for findings                                                                                                    |
| --dry-run            | off         | Fake lab, fake tools, fake model (Section 17): tests the whole loop with no root, VM or API key                                                   |
| --save-sample        | off         | Copies this run into logs/sample_run/ when it ends (Section 16.3)                                                                                 |

## 13.2 controller/run — main()

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION main(cli_args):
>
> IF NOT --dry-run AND not running as root:
>
> ABORT "Mininet needs root: sudo .venv/bin/python -m controller"
>
> cfg ← load_config(cli_args); state ← new_state(cfg)
>
> open_log(state.run_id); LOG run_start (flags, model, git commit)
>
> run_preflight(cfg) // Section 16.2
>
> ON interrupt (Ctrl-C) or terminate signal: state.stop ← "interrupted"
>
> net ← null; snort ← null
>
> TRY:
>
> net ← start_lab(cfg); start_services(net)
>
> config_test(); snort ← start_snort(logs/\<run_id\>/)
>
> reader ← new AlertReader
>
> run_cycles(net, snort, reader, state) // Section 13.3
>
> ON BudgetExceeded: state.stop ← "token budget used up"
>
> ON LLMUnavailable: state.stop ← "LLM API unavailable"
>
> ON any other error: state.stop ← "crash: \<message\>"; LOG error
>
> FINALLY: // always runs
>
> IF net: cleanup_flows(state)
>
> IF snort: stop_snort(snort)
>
> IF net: stop_lab(net)
>
> compute_metrics(state); write_report(state); save_state(state)
>
> LOG run_end (stop reason, metrics)
>
> IF --save-sample: save_sample_run(state.run_id)

## 13.3 run_cycles() — one cycle per attack step

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION run_cycles(net, snort, reader, state):
>
> snort_restarts ← 0; cycles ← 0
>
> WHILE state.stop is not set:
>
> cycles ← cycles + 1
>
> IF state.counters.steps ≥ limits.max_steps:
>
> state.stop ← "step budget used up"; BREAK
>
> IF cycles \> 2 × limits.max_steps: // e.g. every call refused
>
> state.stop ← "too many cycles without a step"; BREAK
>
> result ← attack_turn(state) // Section 10.6
>
> IF result.done: state.stop ← "attack agent finished: " + result.why
>
> BREAK
>
> IF result.step: LOG block_truth (result.step)
>
> WAIT CONFIG.timeouts.snort_flush_s
>
> new ← monitoring_tick(reader, state) // Section 11
>
> IF new is not empty AND state.flags.response_enabled:
>
> response_turn(new, state) // Section 12.3
>
> IF NOT snort_alive(snort):
>
> IF snort_restarts = 1: state.stop ← "IDS down"; BREAK
>
> LOG error "snort died"; snort ← start_snort(...);
>
> snort_restarts ← 1
>
> save_state(state)
>
> // catch alerts from the last step before shutting down
>
> WAIT CONFIG.timeouts.snort_flush_s; new ← monitoring_tick(reader, state)
>
> IF new AND response enabled: response_turn(new, state)
>
> **WHY THE ORDER IS ATTACK → MONITOR → RESPOND**
>
> One probe per cycle makes cause and effect visible on the live log: the step, the alert it caused, the block. It also makes time to detect and time to respond easy to compute, because every finding has exactly one step to link to.

# 14. Metrics — controller/metrics (R4)

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION compute_metrics(state):
>
> steps ← state.attack.steps without outcome error
>
> techniques ← distinct scan_type (or probe_type) in steps
>
> detected ← techniques with ≥ 1 finding linked to one of their steps
>
> detection_rate ← \|detected\| ÷ \|techniques\|
>
> ttd ← \[\] // time to detect
>
> FOR EACH step with at least one linked finding:
>
> APPEND (earliest linked finding.first_seen − step.started_at)
>
> ttr ← \[\] // time to respond
>
> FOR EACH response with applied_at:
>
> APPEND (response.applied_at − its finding.first_seen)
>
> per_technique ← FOR EACH technique: { runs, detected?, first sid,
>
> mean ttd, was it ever blocked? }
>
> unexplained ← findings with linked_attack_step = null
>
> missed ← techniques NOT IN detected
>
> state.metrics ← { techniques_run, techniques_detected, detection_rate,
>
> ttd mean / max, ttr mean / max, per_technique, missed,
>
> unexplained count, adaptation, inference, cost }
>
> // adaptation, inference and cost: next block
>
> **PSEUDOCODE — design spec, not Python**
>
> // adaptation evidence
>
> QUIET ← { slow_syn, fragmented_syn, scapy_probe }
>
> adaptation ← { blocked steps: count with outcome blocked,
>
> switched_to_quiet: count of blocked steps followed by a step
>
> whose technique is in QUIET,
>
> steps_without_reason: count with reason "(no reason given)" }
>
> // was the agent's "blocked" inference right? (from block_truth lines)
>
> inference ← { true_blocked: inferred blocked AND block active,
>
> false_blocked: inferred blocked AND no block,
>
> missed_block: inferred ok AND block active }
>
> cost ← { tokens in / out, llm calls, refusals, approvals }
>
> **WHAT GOES ON THE RESULTS SLIDE**
>
> Detection rate, mean time to detect, mean time to respond, the per-technique detected / missed table, and the adaptation numbers from a run with the Response Agent on versus --no-response — before and after any Snort rule tuning.

# 15. Run Report — controller/report (R4)

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION write_report(state):
>
> md ← new markdown document, saved as logs/\<run_id\>\_report.md
>
> ADD header: run id, date, model, flags, git commit, stop reason
>
> ADD summary table: detection rate, ttd mean/max, ttr mean/max,
>
> steps, techniques, tokens, refusals, approvals
>
> ADD per-technique table: technique \| runs \| detected \| first sid \|
>
> mean ttd \| blocked?
>
> ADD timeline table, one row per step:
>
> step \| time \| tool + args \| reason \| outcome \| findings \| response
>
> ADD responses table: finding \| severity \| rubric severity \| action \|
>
> reason \| applied_at
>
> ADD sections, each only if not empty:
>
> approvals (who, what, answer) · refusals (tool, reason) ·
>
> unexplained alerts · missed techniques ·
>
> rubric disagreements · blocked-inference accuracy
>
> ADD links to logs/\<run_id\>.jsonl and logs/\<run_id\>\_state.json
>
> ON error while writing: WRITE what was finished + "(report incomplete)"

# 16. Helper Scripts (R1 + R4)

## 16.1 lab/reset_lab.sh — after a crash or Ctrl-C

> **PSEUDOCODE — design spec, not Python**
>
> SCRIPT reset_lab:
>
> REQUIRE root
>
> FOR EACH Snort process started from this repo's config: STOP it
>
> CLEAN Mininet leftovers (mn -c)
>
> IF switch s1 still exists: delete every priority-100 flow on it
>
> DELETE stale pid files under logs/
>
> PRINT what was cleaned and "lab reset — safe to run again"

## 16.2 controller/preflight — before every run

| **Check**                   | **Pass when**                                                  | **If it fails**                      |
|-----------------------------|----------------------------------------------------------------|--------------------------------------|
| Root                        | Running as root (skipped with --dry-run)                       | Abort with the sudo command to use   |
| Mininet + OVS               | Mininet imports; the OVS service is active                     | Abort: "start openvswitch-switch"    |
| Leftovers                   | No interfaces named s1-eth\* and no old Mininet hosts          | Abort: "run lab/reset_lab.sh"        |
| Snort                       | snort -V shows 3.x; DAQ afpacket is listed; config test passes | Abort with Snort's error lines       |
| nmap / Scapy                | nmap runs; Scapy imports                                       | Abort: which one is missing          |
| .env                        | API key and both model names are set                           | Abort: "fill in .env"                |
| logs/                       | Folder exists and is writable                                  | Abort                                |
| API (optional, --check-api) | One tiny model call succeeds                                   | Abort: "check the API key / network" |

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION run_preflight(cfg):
>
> results ← RUN each check in the table above, in order
>
> PRINT one line per check: PASS or FAIL + detail
>
> IF any FAIL: ABORT "preflight failed: \<first failure\>"
>
> LOG run_start detail (preflight results)

## 16.3 save_sample_run — the committed example

> **PSEUDOCODE — design spec, not Python**
>
> FUNCTION save_sample_run(run_id):
>
> dest ← logs/sample_run/ // the one logs folder git keeps
>
> EMPTY dest
>
> COPY logs/\<run_id\>.jsonl, \_state.json, \_report.md into dest
>
> COPY logs/\<run_id\>/alert_json.txt and the step\_\*.xml files into dest
>
> SKIP any file over 1 MB (packet captures, huge logs)
>
> SCAN copied files for the API key; IF found: REDACT it
>
> WRITE dest/README.md: which command produced this run, and when

## 16.4 Demo checklist (two terminals)

| **Terminal** | **Steps**                                                                                                                     |
|--------------|-------------------------------------------------------------------------------------------------------------------------------|
| 1 — run      | sudo lab/reset_lab.sh → sudo .venv/bin/python -m controller --model demo → answer the approval prompt when os_detect comes up |
| 2 — watch    | tail -f logs/\<run_id\>.jsonl (filter to decision, tool_request, finding events if it's too busy)                             |
| After        | Open logs/\<run_id\>\_report.md; show the per-technique table and one blocked → quieter-scan sequence                         |

# 17. Tests & Fakes — tests/ (everyone)

## 17.1 Fakes that let most tests run on any laptop

> **PSEUDOCODE — design spec, not Python**
>
> FakeLLM:
>
> holds a scripted list of replies (text, tool requests, or both)
>
> call_model() returns the next one and records what it was sent
>
> FakeLab:
>
> hosts ← { 10.0.0.2: open \[80\], 10.0.0.3: open \[22, 8080\] }
>
> blocked ← false
>
> nmap_scan() writes a canned XML file: the real ports if not blocked,
>
> every port filtered if blocked
>
> block_host() sets blocked ← true; unblock_host() sets it false
>
> FakeSnort:
>
> appends canned alert lines to alert_json.txt for each scan type
>
> (e.g. syn_top_ports → port_scan sid; slow_syn → nothing)
>
> --dry-run wires these in place of the real lab, tools and model

## 17.2 Test list

| **Test**                                                                       | **Proves**                                                  | **Needs**            |
|--------------------------------------------------------------------------------|-------------------------------------------------------------|----------------------|
| Scope guard table (Section 4)                                                  | Nothing outside the lab can be named                        | Nothing              |
| execute(): wrong agent, bad args, out of scope, budget, denied approval        | Every refusal path returns an error result and logs it      | Fakes                |
| nmap XML parser on saved files (open, filtered, host down)                     | Parser handles each shape                                   | tests/samples/\*.xml |
| infer_outcome before/after pairs                                               | "blocked" is set only when results really vanish            | Nothing              |
| Alert reader: half line, bad JSON line, file restarted, file missing           | Reader never crashes and never double-counts                | Sample alert files   |
| build_findings + link_to_step with fixed times                                 | Grouping window and step links are right                    | Nothing              |
| parse_decisions + record_response                                              | Bad JSON, missing findings and unapplied blocks are handled | Nothing              |
| Agent loop with FakeLLM: two tools in one reply, never finishes, cut-off reply | Loop limits and the one-tool rule work                      | FakeLLM              |
| Approval: deny mode, "yes", "y", timeout                                       | Only an exact yes approves                                  | Nothing              |
| Full --dry-run                                                                 | A complete run writes state, log and report                 | All fakes            |
| Live: pingall, ICMP test rule fires, block drops traffic, cleanup removes it   | The real lab behaves as the fakes assume                    | VM                   |

# 18. Errors & Edge Cases

| **Situation**                           | **What the code does**                                                  | **Shows up in**                 |
|-----------------------------------------|-------------------------------------------------------------------------|---------------------------------|
| API rate-limited or overloaded          | Retry after 2, 4, 8 s; then stop the run cleanly                        | llm_call, run_end               |
| Invalid API key                         | Caught by preflight --check-api, or Fatal on first call                 | Terminal + error                |
| Token budget reached                    | Stop: "token budget used up"; report still written                      | run_end                         |
| Model names a target outside the lab    | Refused; the agent is told why and picks again                          | refusal; metrics.cost.refusals  |
| Attack Agent asks for two tools at once | Only the first runs; the second gets an error result                    | tool_request, decision          |
| Model never stops calling tools         | max_llm_calls_per_turn ends the turn                                    | error                           |
| Model gives no reason                   | Step saved with "(no reason given)"                                     | adaptation.steps_without_reason |
| nmap times out / XML unreadable         | Step outcome error; agent told                                          | tool_result                     |
| Snort dies mid-run                      | Restart once; second death stops the run                                | snort_down, error               |
| Alert file not created yet              | Reader returns no alerts                                                | —                               |
| Response JSON invalid twice             | Each new finding gets the rubric severity and monitor                   | decision, responses             |
| Block flow not installed                | Error to the agent; it may retry once in the same turn                  | tool_result                     |
| Ctrl-C or crash                         | finally block: flows removed, Snort and Mininet stopped, partial report | cleanup, run_end                |
| Leftovers from a crashed run            | Preflight fails and points to reset_lab.sh                              | Terminal                        |

# Appendix A — Function Index

| **Function**                                                                                   | **File**                    | **Owner** | **§** |
|------------------------------------------------------------------------------------------------|-----------------------------|-----------|-------|
| load_config                                                                                    | config/ + controller/run    | R4        | 3.1   |
| new_state, save_state, next_id, summary_for                                                    | controller/state            | R4        | 3.2   |
| open_log, log_event                                                                            | controller/log              | R4        | 3.3   |
| parse_ipv4, in_scope, valid_attack_target, valid_sweep_target, valid_block_source, valid_ports | controller/scope            | R4        | 4     |
| needs_approval, ask_operator, handle_request_human_approval                                    | controller/approval         | R3 + R4   | 5     |
| execute, REGISTRY                                                                              | controller/execute          | R4        | 6     |
| call_model                                                                                     | controller/llm              | R4        | 7.1   |
| run_agent_turn, run_requests                                                                   | controller/agent_loop       | R4        | 7.2   |
| start_lab, stop_lab                                                                            | lab/topology                | R1        | 8     |
| start_services, health_check, stop_services                                                    | lab/services                | R1        | 8     |
| config_test, start_snort, snort_alive, stop_snort                                              | ids/snort_runner            | R1        | 9.2   |
| AlertReader, read_new                                                                          | ids/alerts                  | R1        | 9.3   |
| nmap_scan, SCAN_TYPES                                                                          | agents/attack/nmap_wrapper  | R2        | 10.2  |
| parse_nmap_xml, merge_hosts                                                                    | agents/attack/nmap_xml      | R2        | 10.3  |
| infer_outcome                                                                                  | agents/attack/nmap_wrapper  | R2        | 10.4  |
| scapy_probe, interpret, start_step, finish_step                                                | agents/attack/scapy_wrapper | R2        | 10.5  |
| attack_turn                                                                                    | agents/attack/agent         | R2        | 10.6  |
| build_findings, link_to_step, label_findings, monitoring_tick                                  | agents/monitoring/          | R1        | 11    |
| rubric_severity                                                                                | agents/response/rubric      | R3        | 12.1  |
| block_host, unblock_host, cleanup_flows                                                        | agents/response/flows       | R3        | 12.2  |
| response_turn, parse_decisions, record_response                                                | agents/response/agent       | R3        | 12.3  |
| main, run_cycles                                                                               | controller/run              | R4        | 13    |
| compute_metrics                                                                                | controller/metrics          | R4        | 14    |
| write_report                                                                                   | controller/report           | R4        | 15    |
| reset_lab                                                                                      | lab/reset_lab.sh            | R1        | 16.1  |
| run_preflight                                                                                  | controller/preflight        | R4        | 16.2  |
| save_sample_run                                                                                | controller/report           | R4        | 16.3  |
| FakeLLM, FakeLab, FakeSnort                                                                    | tests/                      | Everyone  | 17    |

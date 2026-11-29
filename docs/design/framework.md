**CYB-334 Final Project**

**Track A — Agentic Network Pen-Testing**

System Architecture & Framework Design Document

Version 1.0 — For Internal Team Use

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

# 1. Design Rules

The LLM decides **what to do next**; plain Python decides **whether it is allowed** and **how it is run**. That split keeps us inside Track A's rules no matter what the model asks for.

| **Decision**                                     | **Made by**                      | **Why**                                                           |
|--------------------------------------------------|----------------------------------|-------------------------------------------------------------------|
| Which scan or probe to run next                  | Attack Agent (LLM)               | This is the required "decision based on prior output"             |
| How to group and describe Snort alerts           | Monitoring Agent (LLM, optional) | Parsing is plain code; the LLM only summarizes and labels         |
| Severity of a finding and which response to take | Response Agent (LLM)             | Second agentic decision, made from the alerts                     |
| Whether a target is inside the lab               | Controller (code)                | Scope cannot depend on a model following instructions             |
| Whether an exploitation step may run             | A human, through the controller  | Track A requires explicit human approval, logged                  |
| Building the actual command line                 | Tool wrapper (code)              | The LLM picks from fixed options; it never writes a shell command |
| Logging and metrics                              | Controller (code)                | Every call is logged even if an agent crashes                     |

### Three consequences for how we build it

1.  **Tools take structured arguments, never raw commands.** The model asks for nmap_scan(target, scan_type, ports); the wrapper maps scan_type to a fixed, known flag set. Nothing the model types reaches a shell.

2.  **Each agent call is bounded.** A maximum number of tool calls per turn and per run, so a confused model can't loop forever or burn API credit.

3.  **The controller is the only thing that touches the lab.** Agents return requests; the controller checks, logs, runs, and hands back the result.

# 2. One Demo Run

Each cycle is one probe: the Attack Agent picks it, the controller checks and runs it, and the defenders either miss it or catch it and block the attacker — which changes what the Attack Agent sees on its next turn.

_(figure omitted — see the .docx)_

*Figure 1 — One cycle of a demo run, including the adaptive branch*

Low or medium findings stop at the Response Agent with a monitor action and the loop continues. A run ends when the Attack Agent reports it is done or the step budget runs out; the controller then removes all drop flows so the next run starts clean.

# 3. Shared State Schema

One JSON object per run is the only way agents talk to each other: each agent reads the parts it needs and appends its results, and the controller saves it to disk after every step. R4 writes this shape down by the midpoint; everything else plugs into it.

> **DATA SHAPE — shared state (description, not code)**
>
> {
>
> "run_id": "string, e.g. 2026-11-30T13-20-05",
>
> "scope": { "allowed_cidr": "10.0.0.0/24", "attacker": "10.0.0.1",
>
> "targets": \["10.0.0.2", "10.0.0.3"\] },
>
> "limits": { "max_steps": int, "max_tool_calls_per_turn": int },
>
> "attack": {
>
> "steps": \[ { "step": int, "tool": str, "args": {...},
>
> "reason": "model's stated reason", "started_at": ISO time,
>
> "result_summary": {...}, "outcome": "ok \| blocked \| error" } \],
>
> "known_hosts": \[ { "ip": str, "open_ports": \[
>
> { "port": int, "service": str, "version": str\|null } \] } \]
>
> },
>
> "findings": \[ { "id": str, "first_seen": ISO time, "src": ip, "dst": ip,
>
> "snort_sids": \[int\], "alert_count": int, "label": str,
>
> "linked_attack_step": int\|null } \],
>
> "responses": \[ { "finding_id": str, "severity": "low \| medium \| high",
>
> "action": "none \| monitor \| block_host \| unblock_host",
>
> "reason": str, "approved_by": "auto \| human:\<name\> \| null",
>
> "applied_at": ISO time\|null } \],
>
> "metrics": { "techniques_run": int, "techniques_detected": int,
>
> "time_to_detect_s": \[float\], "time_to_respond_s": \[float\] }
>
> }

### Field notes

- attack.steps\[\].reason is the model's own one-line explanation for choosing that step. It is our best evidence for the agentic requirement, so the prompt must ask for it.

- findings\[\].linked_attack_step ties an alert back to the probe that caused it — that is how we compute detection rate and time to detect.

- responses\[\].approved_by is auto for in-lab blocks and a named human for anything that needed approval. Exploitation never appears here unless a human approved it.

- Raw tool output (nmap XML, raw alert JSON) goes in the decision log, not the state, so the state stays small enough to send in a prompt.

# 4. Tool Definitions

Seven tools cover the whole project. Each is described to the LLM as a name, a one-paragraph description and a JSON input schema; the descriptions are where most of the prompt engineering happens.

| **Tool**               | **Agent**  | **Inputs**                                 | **What the wrapper does**                                                            | **Controller's check**                                           |
|------------------------|------------|--------------------------------------------|--------------------------------------------------------------------------------------|------------------------------------------------------------------|
| nmap_scan              | Attack     | target (IP), scan_type (fixed list), ports | Runs nmap inside h1 with that scan type's flags, saves XML, returns a parsed summary | Target in 10.0.0.0/24 and not h1; scan_type on the list; timeout |
| scapy_probe            | Attack     | target, probe_type (fixed list), port      | Sends one crafted packet type from h1 and reports replies                            | Same as above; cap on packets per call                           |
| read_alerts            | Monitoring | since (timestamp)                          | Reads new lines from Snort's alert_json file, returns parsed alerts                  | Read-only                                                        |
| get_state_summary      | All        | none                                       | Returns a trimmed view of the shared state                                           | Read-only                                                        |
| block_host             | Response   | src_ip, reason                             | Adds a high-priority drop flow for that source on s1                                 | src_ip inside the lab; never a target host; logged               |
| unblock_host           | Response   | src_ip                                     | Removes that drop flow                                                               | Logged                                                           |
| request_human_approval | Any        | action, justification                      | Pauses and asks the operator to type yes or no                                       | Required for any exploitation; answer and name logged            |

### Scan types the Attack Agent can choose

The wrapper owns the flags; the model only sees the names.

| **scan_type**   | **nmap flags**       | **Why it's on the list**                                 |
|-----------------|----------------------|----------------------------------------------------------|
| ping_sweep      | -sn                  | Find live hosts first                                    |
| syn_top_ports   | -sS --top-ports 100  | Fast and noisy; Snort should catch it                    |
| connect_scan    | -sT                  | Different packet pattern from SYN                        |
| service_version | -sV -p \<ports\>     | Follow-up on ports already found open                    |
| slow_syn        | -sS -T1 -p \<ports\> | Low-and-slow; tests whether scan detection still fires   |
| fragmented_syn  | -sS -f -p \<ports\>  | Evasion technique; good for the detected-vs-missed slide |
| os_detect       | -O                   | Optional; noisier, often detected                        |

The slow_syn and fragmented_syn types give the Attack Agent something real to adapt to: when a noisy scan gets the attacker blocked, a smarter next step is a quieter technique, and the results slide can show which ones Snort missed.

# 5. Attack Agent

The Attack Agent is the main proof that the system is agentic: each turn it reads what the last scan found and what happened to it, then picks one next step and says why.

## 5.1 System Prompt Outline

Write the prompt in your own words; it should cover these six points.

1.  **Role:** a reconnaissance agent in an isolated training lab. Its job is to map the lab hosts and services, not to exploit them.

2.  **Scope:** the only valid targets are the listed lab IPs. Anything else will be refused.

3.  **Inputs each turn:** known hosts and ports so far, the last step and its outcome (ok, blocked, error), and the remaining step budget.

4.  **Output rule:** call exactly one tool per turn, and state a one-sentence reason before calling it.

5.  **Adaptation rule:** if a step's outcome is blocked, or returns nothing where something was found before, assume it was detected and consider a quieter technique.

6.  **Stop rule:** finish when every live host's open ports have a service version, or the step budget is spent.

## 5.2 How It Adapts

| **What the agent sees**                               | **A good next step**           | **Why it counts as agentic**                |
|-------------------------------------------------------|--------------------------------|---------------------------------------------|
| Nothing known yet                                     | ping_sweep on the lab subnet   | Starting point                              |
| h2 and h3 are up                                      | syn_top_ports on h2            | Chooses a target from discovered hosts      |
| h2 has 80/tcp open                                    | service_version on h2, port 80 | Follows up on a specific finding            |
| Last scan on h3 came back empty after earlier results | slow_syn on h3's known ports   | Infers it was blocked and changes technique |
| Slow scan also blocked                                | Stop and report                | Recognizes the defense held                 |

> **HOW TO PROVE IT'S REALLY ADAPTING**
>
> Run it twice — Response Agent off, then on — and compare the step sequences.
>
> Check that each step's reason field mentions the previous result, not a generic plan.

# 6. Monitoring Agent

The Monitoring Agent is mostly plain code: Snort 3 writes alerts as JSON lines, a parser turns them into findings, and the LLM step is optional polish that groups and labels them. Its pseudocode is in **CYB334_Pseudocode.docx**, Section 4.

## 6.1 Snort 3 Configuration to Plan For

- Turn on the alert_json logger writing to a file, with at least timestamp, source and destination address and port, protocol, gid, sid and message.

- Enable the built-in port_scan inspector so fast SYN and connect scans alert without custom rules.

- Write our own ids/local.rules, one rule per technique on the Attack Agent's list. Keep our SIDs at 1,000,000 and up so they never clash with community rules.

## 6.2 Detection Plan by Technique

| **Technique**   | **What the rule should match**                                 | **Expect to catch?**                          |
|-----------------|----------------------------------------------------------------|-----------------------------------------------|
| Ping sweep      | ICMP echo requests from h1 to lab hosts                        | **Yes**                                       |
| SYN top ports   | port_scan inspector, plus a threshold on SYNs from one source  | **Yes**                                       |
| Connect scan    | port_scan inspector (full handshakes to many ports)            | **Yes**                                       |
| Service version | Connections to open ports carrying nmap's probe payloads       | **Sometimes — tune and record**               |
| Slow SYN        | Same SYNs spread over minutes; needs a longer threshold window | **Likely missed at first — our tuning story** |
| Fragmented SYN  | Tiny IP fragments to lab hosts                                 | **Depends on defrag settings — record it**    |

Linking each finding back to an attack step gives our two key numbers: **detection rate** (techniques with at least one linked finding ÷ techniques run) and **time to detect** (finding.first_seen − step.started_at).

# 7. Response Agent

The Response Agent reads new findings, rates each against a fixed rubric, and picks one action. It is the second agentic decision, and the one the audience notices most because it visibly stops the attacker.

## 7.1 Severity Rubric

Put this in the system prompt so ratings are consistent and explainable.

| **Severity** | **Typical evidence**                                                   | **Default action**                   |
|--------------|------------------------------------------------------------------------|--------------------------------------|
| **Low**      | One ping sweep or a few probes, no ports targeted                      | monitor (log only)                   |
| **Medium**   | A port scan against one host                                           | monitor, or block_host if it repeats |
| **High**     | Scans against several hosts, or version/OS fingerprinting after a scan | block_host on the source             |

## 7.2 Rules the Prompt Must State

1.  Act only on sources inside the lab, and never block a target host.

2.  Give a one-sentence reason that cites the finding (sids, count, hosts).

3.  Prefer the least drastic action that fits the rubric.

4.  If an action is outside the list (anything that changes a target host, or any offensive step), call request_human_approval instead of acting.

## 7.3 Approval Gate

In-lab blocks on s1 run automatically and are logged as approved_by: auto. Anything else pauses the run and asks the operator at the terminal; the answer, the operator's name and the time are logged. Since we have no exploitation step the gate should rarely fire — we still build it and show it once in the demo, because it is a stated Track A requirement.

**Time to respond** = response.applied_at − finding.first_seen. Report it beside time to detect on the results slide.

# 8. Controller

The controller is ordinary Python with no LLM in it: it starts the lab, runs the three agents in a cycle, and is the only code allowed to run a tool. Build the scope guard and the log **first** and test them before any agent exists. Its pseudocode is in **CYB334_Pseudocode.docx**, Sections 2–3.

## 8.1 Decision Log Format

One JSON object per line (JSONL) in logs/\<run_id\>.jsonl. Every line has time, run_id, agent, event and event-specific fields.

| **event**    | **Logged when**                            | **Extra fields**                        |
|--------------|--------------------------------------------|-----------------------------------------|
| llm_call     | Every LLM API request                      | model, input/output tokens, stop reason |
| tool_request | An agent asks for a tool                   | tool, arguments                         |
| refusal      | The controller blocks a request            | tool, arguments, reason                 |
| approval     | The human gate fires                       | action, answer, operator name           |
| tool_result  | A tool finishes                            | summary, raw output file path, duration |
| decision     | An agent gives its final answer for a turn | decision, reason                        |

One file per run makes the demo easy: tail -f it on screen while the run is live.

## 8.2 Metrics

Detection rate, mean time to detect, mean time to respond, and a per-technique detected/missed table — all computed from the state at the end of a run and written into a markdown run report the slides can quote.

# 9. Repo Layout & Branch Workflow

One GitHub repo, one folder per role, and one branch per role merged through pull requests.

> **REPO STRUCTURE**
>
> CYB_334_Agentic_Network_PEN_Testing/
>
> ├── README.md setup + run steps (must work on a clean VM)
>
> ├── CONTRIBUTIONS.md draft of the contribution report, updated weekly
>
> ├── .env.example variable names only — real .env is gitignored
>
> ├── config/ model names, limits, lab IPs
>
> ├── lab/ Mininet topology, target service start-up ← R1
>
> ├── ids/ snort.lua overrides, local.rules, alert parser ← R1
>
> ├── agents/
>
> │ ├── attack/ prompt, nmap + scapy wrappers ← R2
>
> │ ├── monitoring/ findings builder, optional LLM labeler ← R1
>
> │ └── response/ prompt, rubric, block/unblock wrappers ← R3
>
> ├── controller/ main loop, scope guard, approval gate, log, metrics ← R4
>
> ├── tests/ scope guard + parser tests, sample alert files
>
> ├── logs/ run logs (gitignored except one sample run)
>
> └── docs/ architecture diagram, slides, demo script

| **Branch**     | **Who**                | **Rule**                                                               |
|----------------|------------------------|------------------------------------------------------------------------|
| main           | Nobody pushes directly | Always runs; tag v-midpoint on Nov 18 and v-final before submitting    |
| dev            | Merge target           | Integration branch; merged to main only after an end-to-end run passes |
| lab-ids        | R1                     | Topology, Snort config, rules, parser                                  |
| attack-agent   | R2                     | Attack Agent and its tools                                             |
| response-agent | R3                     | Response Agent, rubric, approval gate                                  |
| controller     | R4                     | Controller, state, log, metrics, README                                |

> **HOUSE RULES**
>
> The API key lives in a gitignored .env file — never commit it.
>
> Every pull request gets one reviewer from another role.
>
> Commit your own work under your own GitHub account so the history backs up the contribution percentages.

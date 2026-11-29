# Shared state schema (agreed shape — R4)

One JSON object per run, saved to `logs/<run_id>_state.json` after every cycle. It is the
only way agents talk to each other. Source of truth in code: `controller/state.py: new_state()`.
Full rationale: Framework doc §3.

```text
run_id            "2026-11-30T13-20-05"
started_at        ISO UTC
run_dir           "logs/<run_id>/"   raw nmap XML, alert_json.txt, snort.log
scope             {allowed_cidr, attacker, targets[]}
limits            copy of config limits
attack.steps[]    {step, tool, args, reason, started_at, ended_at,
                   result_summary, outcome: ok|blocked|error}
attack.known_hosts[] {ip, open_ports: [{port, service, version|null}]}
attack.no_tool_turns  int, attack turns in a row with no tool call (3 ends the run)
findings[]        {id F-001, src, dst, snort_sids[], snort_gids[], msg, first_seen, last_seen,
                   alert_count, label, linked_attack_step|null}
responses[]       {id R-001, finding_id, severity, rubric_severity, action,
                   reason, approved_by: auto|human:<name>|null, applied_at|null}
approvals[]       {agent, action, approved, by, time}
active_blocks     {src_ip: {applied_at, reason, finding_ids}}
counters          {steps, tool_calls, refusals, llm_calls, tokens_in, tokens_out}
flags             {response_enabled, model, approval_mode, dry_run}
warnings[]        one-shot notes for the next attack summary
metrics           filled at the end by controller/metrics.py
stop              null while running; the stop reason afterwards
```

Rules
- Every timestamp is ISO 8601 UTC with milliseconds (`controller/clock.py`).
- Agents never write the state; the controller records what tools return.
- Raw tool output stays in `run_dir`, never in the state.
- Changing a field name? Update `new_state()`, this file, and tell the team in the PR.

"""
agents/report/agent.py — the Report Writer: one model call at the end of a run
that turns the finished state into a readable HTML report.  (Owner: R4)

Ported from the CYB-332 report writer.  Same idea: count the numbers in code
so the model never has to (it miscounts), hand it the run data, and ask for one
complete HTML document with inline CSS.  What changed for CYB-334:

  * Severity scale is ours: low / medium / high (from the Response Agent),
    and the overall risk is the highest severity any response gave.
  * The data comes from the shared state and controller/metrics.py, not from
    a recon dict: steps with the agent's own reasons, findings, responses,
    approvals and the detection / time-to-detect / time-to-respond numbers.
  * It uses the controller's model client (token budget, retries, llm_call
    logging) instead of its own, and it is NOT given any tools.
  * The full prompt is not copied into the decision log (it can be tens of
    kilobytes); the llm_call line already records tokens and stop reason.
  * The HTML is made safe to open: scripts are removed and a Content Security
    Policy that blocks scripts and outside requests is put first in the page.
    Strings in the run data (Snort messages, nmap service banners) come from
    the lab, so they are treated as untrusted.

It runs only with --llm-report, after metrics and the markdown report are
written (controller/run.py).  The markdown report stays the record of truth;
this is the presentable version.  Nothing here can fail the run: main() wraps
the call in _safe(), and every "can't do it" path logs and returns None.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from agents.common import load_prompt
from config.loader import all_secrets
from controller.llm import call_model
from controller.log import log_event
from controller.metrics import compute_metrics, technique_of

PROMPT_FILE = Path(__file__).with_name("prompt.txt")
AGENT = "report"

SEVERITY_ORDER = ("high", "medium", "low")

# Run endings where another model call is pointless (no budget / no API).
SKIP_STOP_PREFIXES = ("token budget", "LLM")

# The first thing in the page: no scripts, no outside requests; inline CSS and
# inline (data:) images are allowed so the report still looks right.
CSP_META = ('<meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">')

TASK_TEXT = (
    "Write the run report for the CYB 334 lab run described by the data below. "
    "Follow the structure in your instructions. Every number you show must come "
    "from this data; do not compute new ones.\n"
    "Return ONLY one complete HTML document with inline CSS. No markdown, no text "
    "outside the HTML, no scripts, no links to outside resources."
)


# ------------------------------------------------------------- counting in code
def count_severities(responses: list[dict]) -> dict[str, int]:
    """How many responses fell into each severity.  Anything that is not
    low / medium / high is counted as "unrated" rather than guessed."""
    counts = {"high": 0, "medium": 0, "low": 0, "unrated": 0}
    for r in responses:
        severity = r.get("severity")
        counts[severity if severity in SEVERITY_ORDER else "unrated"] += 1
    return counts


def overall_risk(counts: Mapping[str, int]) -> str:
    """The highest severity that occurred at least once, or "none"."""
    for level in SEVERITY_ORDER:
        if counts.get(level, 0) > 0:
            return level
    return "none"


# ---------------------------------------------------------------- the run data
def build_report_data(state: Mapping[str, Any]) -> dict[str, Any]:
    """Everything the report needs, in a compact, model-friendly shape.
    Raw tool output (nmap XML, alert_json) is never included — only the state."""
    flags = state.get("flags", {})
    responses = state.get("responses", [])
    counts = count_severities(responses)
    return {
        "run": {
            "run_id": state.get("run_id"),
            "started_at": state.get("started_at"),
            "provider": flags.get("provider", "anthropic"),
            "model": flags.get("model"),
            "stop_reason": state.get("stop"),
            "response_agent_enabled": flags.get("response_enabled"),
            "approval_mode": flags.get("approval_mode"),
        },
        "scope": state.get("scope"),
        "overall_risk": overall_risk(counts),
        "severity_counts": counts,
        "metrics": state.get("metrics", {}),
        "known_hosts": state.get("attack", {}).get("known_hosts", []),
        "steps": [
            {"step": s.get("step"), "technique": technique_of(s), "tool": s.get("tool"),
             "args": s.get("args"), "reason": s.get("reason"), "outcome": s.get("outcome"),
             "started_at": s.get("started_at")}
            for s in state.get("attack", {}).get("steps", [])
        ],
        "findings": [
            {k: f.get(k) for k in ("id", "src", "dst", "snort_sids", "msg", "alert_count",
                                   "first_seen", "label", "linked_attack_step")}
            for f in state.get("findings", [])
        ],
        "responses": [
            {k: r.get(k) for k in ("id", "finding_id", "severity", "rubric_severity", "action",
                                   "reason", "approved_by", "applied_at")}
            for r in responses
        ],
        "approvals": state.get("approvals", []),
        "active_blocks_at_end": list(state.get("active_blocks", {}).keys()),
    }


def fit_to_size(data: dict[str, Any], max_chars: int) -> dict[str, Any]:
    """Keep the JSON under max_chars by dropping the OLDEST steps, then the
    oldest findings.  Metrics, responses and approvals are always kept (they
    are small and they are the point of the report).  Notes what was dropped
    so the model can say the timeline is partial."""
    dropped = {"steps": 0, "findings": 0}
    while len(json.dumps(data, default=str)) > max_chars:
        for key in ("steps", "findings"):
            if data[key]:
                data[key] = data[key][1:]
                dropped[key] += 1
                break
        else:
            break                     # nothing left that we are willing to drop
    if any(dropped.values()):
        data["omitted_oldest"] = dropped
    return data


def build_user_message(data: Mapping[str, Any]) -> str:
    return f"{TASK_TEXT}\n\nRUN DATA (JSON):\n{json.dumps(data, indent=1, default=str)}"


# ------------------------------------------------------------- the model's HTML
_FENCE = re.compile(r"```[a-zA-Z]*\s*(.*?)```", re.DOTALL)
_DOC_START = re.compile(r"<!doctype\s+html[^>]*>|<html[\s>]", re.IGNORECASE)
_DOCTYPE = re.compile(r"<!doctype[^>]*>", re.IGNORECASE)
_SCRIPT_BLOCK = re.compile(r"<script\b.*?</script\s*>", re.IGNORECASE | re.DOTALL)
_SCRIPT_TAG = re.compile(r"</?script\b[^>]*>", re.IGNORECASE)


def extract_html(text: Optional[str]) -> Optional[str]:
    """Pull the HTML document out of the reply: drop ``` fences and any chatter
    before <!DOCTYPE>/<html> or after </html>.  None if there is no document."""
    if not text:
        return None
    fenced = _FENCE.search(text)
    if fenced and _DOC_START.search(fenced.group(1)):
        text = fenced.group(1)
    start = _DOC_START.search(text)
    if not start:
        return None
    html = text[start.start():]
    end = html.lower().rfind("</html>")
    if end == -1:
        return None                   # no closing tag: the document is incomplete
    return html[: end + len("</html>")]


def make_safe(html: str, secrets: Iterable[str] = ()) -> str:
    """Remove scripts, put the CSP first, and redact any API key if it somehow
    appears.  The CSP goes straight after the doctype, before <html>: browsers
    then place it first in <head>, so it applies to everything after it — even
    if the model wrote an element before its own <head>."""
    html = _SCRIPT_BLOCK.sub("", html)
    html = _SCRIPT_TAG.sub("", html)
    html = _DOCTYPE.sub("", html, count=1).lstrip()
    for secret in secrets:
        if secret and len(secret) >= 8:
            html = html.replace(secret, "[redacted]")
    return f"<!DOCTYPE html>\n{CSP_META}\n{html}\n"


def _reply_text(response: Any) -> str:
    parts = []
    for block in getattr(response, "content", None) or []:
        kind = block.get("type") if isinstance(block, Mapping) else getattr(block, "type", None)
        if kind == "text":
            parts.append(block.get("text") if isinstance(block, Mapping) else getattr(block, "text", ""))
    return "".join(p or "" for p in parts)


def report_limits(cfg: Mapping[str, Any]) -> tuple[int, int]:
    """(max output tokens, max input chars).  Groq's free tier caps tokens per
    minute, and one request must fit inside that, so it gets smaller limits."""
    if cfg["flags"].get("provider") == "groq":
        groq = cfg["llm"]["groq"]
        return groq["report_max_output_tokens"], groq["report_max_input_chars"]
    return cfg["report"]["max_output_tokens"], cfg["report"]["max_input_chars"]


def report_path(state: Mapping[str, Any]) -> Path:
    """logs/<run_id>_report.html — next to the markdown report."""
    return Path(state["run_dir"]).parent / f"{state['run_id']}_report.html"


# ----------------------------------------------------------------- the agent
def write_llm_report(cfg: Mapping[str, Any], state: dict, llm: Any = None) -> Optional[str]:
    """Write logs/<run_id>_report.html with one model call.  Returns the path,
    or None (and an "error" log line) when no report could be written.

    1. skip if the run ended because the budget or the API was gone
    2. make sure metrics exist (main() normally computed them already)
    3. build the run data in code, trimmed to report.max_input_chars
    4. one model call, no tools, report.max_output_tokens / report.timeout_s
    5. reply cut off, or no HTML document in it -> log error, return None
    6. make the HTML safe, write it, log a "decision" line
    """
    stop = str(state.get("stop") or "")
    if stop.startswith(SKIP_STOP_PREFIXES):
        log_event("error", AGENT, where="report", message=f"HTML report skipped: run ended with '{stop}'")
        return None

    if not state.get("metrics"):
        compute_metrics(state)

    max_out, max_chars = report_limits(cfg)
    data = fit_to_size(build_report_data(state), max_chars)
    messages = [{"role": "user", "content": build_user_message(data)}]

    caller = llm.call_model if llm is not None else call_model
    response = caller(cfg, AGENT, load_prompt(PROMPT_FILE), [], messages, state,
                      max_tokens=max_out, timeout_s=cfg["report"]["timeout_s"])

    if getattr(response, "stop_reason", None) == "max_tokens":
        log_event("error", AGENT, where="report",
                  message="HTML report was cut off at report.max_output_tokens; not written")
        return None

    html = extract_html(_reply_text(response))
    if html is None:
        log_event("error", AGENT, where="report", message="reply was not a complete HTML document")
        return None

    path = report_path(state)
    path.write_text(make_safe(html, all_secrets(cfg)), encoding="utf-8")
    log_event("decision", AGENT, report_file=path.name, overall_risk=data["overall_risk"],
              omitted_oldest=data.get("omitted_oldest"))
    return str(path)

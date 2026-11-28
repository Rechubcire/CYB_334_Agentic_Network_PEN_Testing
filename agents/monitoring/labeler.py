"""
agents/monitoring/labeler.py — OPTIONAL LLM polish: a short label per finding.
(Owner: R1 · Pseudocode §11)  The system works without it (--label turns it on).

One model call per tick, no tools.  Whatever the model says, every finding
ends up with a label: a bad or missing answer falls back to Snort's msg.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

from controller.log import log_event

MAX_LABEL_WORDS = 8
MAX_LABEL_CHARS = 80
LABEL_MAX_TOKENS = 400

SYSTEM_PROMPT = (
    "You label intrusion-detection findings from an isolated training lab. "
    "For each finding, write a plain-English label of at most 8 words saying what the "
    "traffic looks like (for example 'TCP SYN port scan of web server'). "
    "Reply with ONLY a JSON object mapping each finding id to its label."
)


def _strip_fences(text: str) -> str:
    """Remove ```json ... ``` fences the model sometimes adds (CYB-332 safe_json_parse)."""
    text = text.strip()
    match = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    return match.group(1).strip() if match else text


def _good_label(value: Any) -> bool:
    return (isinstance(value, str) and value.strip() != ""
            and len(value.split()) <= MAX_LABEL_WORDS and len(value) <= MAX_LABEL_CHARS)


def _reply_text(response: Any) -> str:
    parts = []
    for block in getattr(response, "content", None) or []:
        kind = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
        if kind == "text":
            parts.append(block.get("text") if isinstance(block, dict) else getattr(block, "text", ""))
    return "".join(p or "" for p in parts)


def label_findings(cfg: Mapping[str, Any], findings: list[dict], state: dict, llm: Any = None) -> None:
    """Fill finding["label"] in place.

    labeling off (cfg["monitoring"]["label_with_llm"] False) or no findings:
        label = finding["msg"]; return
    else ONE model call, no tools: "Give each finding a label of at most 8 words,
        as JSON {id: label}". Use reply[id] only if it is a short string, else msg.
    """
    if not findings:
        return
    if not cfg["monitoring"].get("label_with_llm"):
        for f in findings:
            f["label"] = f["msg"]
        return

    view = [{"id": f["id"], "src": f["src"], "dst": f["dst"], "msg": f["msg"],
             "snort_sids": f["snort_sids"], "alert_count": f["alert_count"]} for f in findings]
    messages = [{"role": "user", "content":
                 "Give each finding a label of at most 8 words, as JSON {id: label}.\n"
                 + json.dumps(view)}]
    labels: dict = {}
    try:
        if llm is not None:
            response = llm.call_model(cfg, "monitoring", SYSTEM_PROMPT, [], messages, state,
                                      max_tokens=LABEL_MAX_TOKENS)
        else:
            from controller.llm import call_model
            response = call_model(cfg, "monitoring", SYSTEM_PROMPT, [], messages, state,
                                  max_tokens=LABEL_MAX_TOKENS)
        parsed = json.loads(_strip_fences(_reply_text(response)))
        if isinstance(parsed, dict):
            labels = parsed
    except (ValueError, TypeError) as exc:
        log_event("error", "monitoring", where="label_findings", message=f"bad label reply: {exc}")
    # Budget / API errors (BudgetExceeded, LLMUnavailable, LLMFatal) propagate on
    # purpose: main() turns them into a clean stop, same as for the other agents.

    for f in findings:
        label = labels.get(f["id"])
        f["label"] = label.strip() if _good_label(label) else f["msg"]
    log_event("decision", "monitoring", labels={f["id"]: f["label"] for f in findings})

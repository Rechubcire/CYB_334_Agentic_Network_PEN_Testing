"""
agents/monitoring/labeler.py — OPTIONAL LLM polish: a short label per finding.
(Owner: R1 · Pseudocode §11)  Build this LAST; the system works without it.
"""

from __future__ import annotations

from typing import Any, Mapping


# ------------------------------------------------------------------- TODO (R1)
def label_findings(cfg: Mapping[str, Any], findings: list[dict], state: dict, llm: Any = None) -> None:
    """Fill finding["label"] in place.

    labeling off (cfg["monitoring"]["label_with_llm"] False) or no findings:
        label = finding["msg"]; return
    else ONE model call, no tools: "Give each finding a label of at most 8 words,
        as JSON {id: label}". Use reply[id] only if it is a short string, else msg.
    Strip ``` fences before json.loads (the old CYB-332 safe_json_parse trick).
    """
    raise NotImplementedError("TODO(R1): label_findings — Pseudocode §11")

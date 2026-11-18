"""
agents/response/rubric.py — the severity rubric in code.  (Owner: R3 · Pseudocode §12.1)

The rubric lives in the prompt; this copy gives an EXPECTED severity so the
report can show where the model agreed or disagreed with it.
Keep it in sync with prompt.txt.
"""

from __future__ import annotations

from typing import Mapping

SEVERITIES = ("low", "medium", "high")
ACTIONS = ("none", "monitor", "block_host", "unblock_host")


# ------------------------------------------------------------------- TODO (R3)
def rubric_severity(finding: Mapping, state: Mapping) -> str:
    """hosts_hit = distinct dst of findings from the same src in the last 60 s
    hosts_hit >= 2, or the linked step is service_version / os_detect run after an
        earlier scan                                      -> "high"
    sid is a port-scan / scan rule (gid 122 or our scan SIDs) -> "medium"
    else                                                   -> "low" """
    raise NotImplementedError("TODO(R3): rubric_severity — Pseudocode §12.1")

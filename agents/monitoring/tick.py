"""
agents/monitoring/tick.py — one Monitoring Agent tick per cycle.  (Owner: R1 · Pseudocode §11)

Called by controller.run.run_cycles after every attack step (and once more
at the end of the run).  Returns only the brand-new findings, which go to the
Response Agent.
"""

from __future__ import annotations

from typing import Any, Mapping

from agents.monitoring.findings import build_findings
from agents.monitoring.labeler import label_findings
from controller.log import log_event
from ids.alerts import read_new


def monitoring_tick(cfg: Mapping[str, Any], reader, state: dict, llm: Any = None) -> list[dict]:
    """alerts = ids.alerts.read_new(reader, state)
    log_event("alerts", "monitoring", count=len(alerts), malformed=reader.malformed)
    new = build_findings(cfg, alerts, state); label_findings(cfg, new, state, llm)
    return new"""
    if reader is None:                      # no IDS attached (should not happen in a run)
        return []
    alerts = read_new(reader, state)
    log_event("alerts", "monitoring", count=len(alerts), malformed=reader.malformed)
    new = build_findings(cfg, alerts, state)
    label_findings(cfg, new, state, llm)
    return new

"""
agents/monitoring/tick.py — one Monitoring Agent tick per cycle.  (Owner: R1 · Pseudocode §11)
"""

from __future__ import annotations

from typing import Any, Mapping


# ------------------------------------------------------------------- TODO (R1)
def monitoring_tick(cfg: Mapping[str, Any], reader, state: dict, llm: Any = None) -> list[dict]:
    """alerts = ids.alerts.read_new(reader, state)
    log_event("alerts", "monitoring", count=len(alerts), malformed=reader.malformed)
    new = build_findings(cfg, alerts, state); label_findings(cfg, new, state, llm)
    return new"""
    raise NotImplementedError("TODO(R1): monitoring_tick — Pseudocode §11")

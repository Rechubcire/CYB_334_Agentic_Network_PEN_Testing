"""
controller/metrics.py — numbers for the results slide.  (Owner: R4 · Pseudocode §14)

Computed only from the saved state at the end of a run, so it can be re-run on
an old state file:  python -c "from controller.metrics import ...".

What goes on the results slide: detection rate, mean time to detect, mean time
to respond, per-technique detected/missed table, and the adaptation numbers
from a run with the Response Agent on vs --no-response.
"""

from __future__ import annotations

from config.settings import QUIET_TECHNIQUES  # noqa: F401  (used by the adaptation block)


def compute_metrics(state: dict) -> dict:
    """Fill state["metrics"] and return it.

    steps        = attack steps whose outcome is not "error"
    techniques   = distinct scan_type (or probe_type) among those steps
    detected     = techniques with >= 1 finding linked to one of their steps
    detection_rate = |detected| / |techniques|
    ttd          = earliest linked finding.first_seen - step.started_at, per detected step
    ttr          = response.applied_at - its finding.first_seen, per applied response
    per_technique: runs, detected?, first sid, mean ttd, ever blocked?
    missed, unexplained (findings with linked_attack_step None)
    adaptation   : blocked steps, switched_to_quiet (blocked step followed by a
                   QUIET_TECHNIQUES step), steps_without_reason
    inference    : true_blocked / false_blocked / missed_block — from the
                   block_truth lines in the decision log
    cost         : tokens in/out, llm calls, refusals, approvals
    Use controller.clock.seconds_between for every time difference.
    """
    raise NotImplementedError("TODO(R4): compute_metrics — Pseudocode §14")

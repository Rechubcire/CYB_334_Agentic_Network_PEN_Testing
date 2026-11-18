"""
ids/alerts.py — read Snort's alert_json file safely while Snort is writing it.
(Owner: R1 · Pseudocode §9.3)

Snort appends one JSON object per line while we read the same file, so the
reader must cope with: a file that does not exist yet, a half-written last
line, a malformed line, and a file that restarted (got shorter).

Alert record handed to the Monitoring Agent (one per good line):
    {"time": ISO UTC, "src": ip, "dst": ip, "dst_port": int|None,
     "proto": str, "gid": int, "sid": int, "msg": str}
Alerts where src or dst is outside the lab are dropped (controller.scope.in_scope).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


@dataclass
class AlertReader:
    path: Path
    offset: int = 0          # bytes already consumed
    leftover: str = ""       # half line kept for the next read
    malformed: int = 0       # running count of lines that failed to parse

    @classmethod
    def for_run(cls, cfg: Mapping[str, Any], run_dir: str) -> "AlertReader":
        return cls(path=Path(run_dir) / cfg["snort"]["alert_file_name"])


# ------------------------------------------------------------------- TODO (R1)
def parse_snort_time(text: str, year: int) -> str:
    """Snort's timestamp has no year, e.g. '11/30-18:20:05.123456'.
    With -U it is UTC. Return ISO UTC with milliseconds (controller.clock format).
    `year` comes from the run's start time."""
    raise NotImplementedError("TODO(R1): parse_snort_time — Pseudocode §9.3")


def read_new(reader: AlertReader, state: Mapping[str, Any]) -> list[dict]:
    """Return the alerts appended since the last call.  (Pseudocode §9.3)

    file missing           -> []
    size < reader.offset   -> file restarted: offset = 0
    read from offset to end; offset += bytes read
    text = leftover + chunk; split on newlines; keep a trailing partial line in leftover
    each complete line: json.loads -> normalize to the record above;
        bad JSON -> reader.malformed += 1, continue
        keep only if in_scope(src) and in_scope(dst)
    Tip: open in binary mode and decode, so offset counts bytes, not characters.
    """
    raise NotImplementedError("TODO(R1): read_new — Pseudocode §9.3")

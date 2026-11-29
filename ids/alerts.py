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

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from controller.clock import parse_iso
from controller.scope import in_scope


@dataclass
class AlertReader:
    path: Path
    offset: int = 0          # bytes already consumed
    # Unfinished last line, kept as BYTES. Decoding it early would turn a multi-byte
    # UTF-8 character cut between two reads into replacement characters.
    leftover: bytes = b""
    malformed: int = 0       # running count of lines that failed to parse

    @classmethod
    def for_run(cls, cfg: Mapping[str, Any], run_dir: str) -> "AlertReader":
        return cls(path=Path(run_dir) / cfg["snort"]["alert_file_name"])


def parse_snort_time(text: str, year: int) -> str:
    """Snort's timestamp has no year, e.g. '11/30-18:20:05.123456'.
    With -U it is UTC. Return ISO UTC with milliseconds (controller.clock format).
    `year` comes from the run's start time.  Also accepts 'YY/MM/DD-...' (snort -y)."""
    date_part, _, time_part = text.strip().partition("-")
    pieces = date_part.split("/")
    if len(pieces) == 3:                         # snort -y: 26/11/30
        yy, month, day = (int(p) for p in pieces)
        year = 2000 + yy if yy < 100 else yy
    elif len(pieces) == 2:
        month, day = (int(p) for p in pieces)
    else:
        raise ValueError(f"bad snort timestamp {text!r}")
    clock, _, frac = time_part.partition(".")
    hour, minute, second = (int(p) for p in clock.split(":"))
    micro = int((frac + "000000")[:6]) if frac else 0
    dt = datetime(year, month, day, hour, minute, second, micro, tzinfo=timezone.utc)
    return dt.isoformat(timespec="milliseconds")


def _run_year(state: Mapping[str, Any]) -> int:
    try:
        return parse_iso(state["started_at"]).year
    except (KeyError, TypeError, ValueError):
        return datetime.now(timezone.utc).year


def _normalize(raw: Mapping[str, Any], year: int) -> dict:
    """One alert_json object -> the alert record in the module docstring."""
    port = raw.get("dst_port")
    return {
        "time": parse_snort_time(str(raw["timestamp"]), year),
        "src": raw.get("src_addr"),
        "dst": raw.get("dst_addr"),
        "dst_port": int(port) if isinstance(port, int) else None,
        "proto": raw.get("proto"),
        "gid": raw.get("gid"),
        "sid": raw.get("sid"),
        "msg": raw.get("msg") or "",
    }


def read_new(reader: AlertReader, state: Mapping[str, Any]) -> list[dict]:
    """Return the alerts appended since the last call.  (Pseudocode §9.3)

    file missing           -> []
    size < reader.offset   -> file restarted: offset = 0
    read from offset to end; offset += bytes read
    data = leftover + chunk (bytes); split on b"\n"; keep a trailing partial line as bytes
    each complete line: decode UTF-8, json.loads -> normalize to the record above;
        bad JSON -> reader.malformed += 1, continue
        keep only if in_scope(src) and in_scope(dst)
    Binary mode so offset counts bytes, not characters.  Decoding happens per complete
    line only, so a character split across two reads is joined back together first.
    """
    path = Path(reader.path)
    if not path.exists():
        return []
    if path.stat().st_size < reader.offset:          # Snort restarted: new, shorter file
        reader.offset = 0
        reader.leftover = b""
    with open(path, "rb") as fh:
        fh.seek(reader.offset)
        chunk = fh.read()
    reader.offset += len(chunk)

    data = reader.leftover + chunk                   # still bytes: no decoding yet
    pieces = data.split(b"\n")
    # The last piece has no newline after it yet: keep it as bytes for the next read.
    # It is b"" when the data ended in a newline.
    reader.leftover = pieces.pop()
    lines = pieces

    year = _run_year(state)
    alerts: list[dict] = []
    for raw_line in lines:
        # Each line is complete, so every multi-byte character in it is whole now.
        line = raw_line.decode("utf-8", "replace")
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("not an object")
            alert = _normalize(raw, year)
        except (ValueError, KeyError, TypeError):
            reader.malformed += 1
            continue
        if in_scope(alert["src"], state) and in_scope(alert["dst"], state):
            alerts.append(alert)
    alerts.sort(key=lambda a: a["time"])
    return alerts

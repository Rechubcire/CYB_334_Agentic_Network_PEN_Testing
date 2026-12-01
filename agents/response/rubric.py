"""
agents/response/rubric.py — the severity rubric in code.  (Owner: R3 · Pseudocode §12.1)

The rubric lives in the prompt; this copy gives an EXPECTED severity so the
report can show where the model agreed or disagreed with it.
Keep it in sync with prompt.txt.

Rubric (checked in this order, first match wins):
  high   — the same source PORT-SCANNED 2+ distinct hosts inside the window (only
           scan findings count, and never ones caused by a ping_sweep), OR the
           finding's attack step was a fingerprinting scan (service_version or
           os_detect) that ran after an earlier step.
  medium — the finding is a scan rule: its Snort gid is in scan_gids (122 =
           port_scan inspector) or one of its sids is in scan_sids.
  low    — everything else (e.g. ICMP only, a handful of probes).

Every function here is defensive: a missing key, a None, or a value of the wrong
type is treated as "absent", never as a crash.  A broken finding must not stop
the Response Agent from running.
"""

from __future__ import annotations

from typing import Any, Mapping

from controller.clock import parse_iso, seconds_between

SEVERITIES = ("low", "medium", "high")
ACTIONS = ("none", "monitor", "block_host", "unblock_host")

# Defaults used only when rubric_severity() gets no cfg (old callers, quick checks).
# config/settings.py SETTINGS["response"] is the REAL source; keep these equal to it.
DEFAULT_SCAN_GIDS = (122,)   # Snort's port_scan inspector
DEFAULT_SCAN_SIDS = ()       # filled from ids/local.rules once R1 adds the scan SIDs
DEFAULT_WINDOW_S = 60        # Pseudocode §12.1: "the last 60 s"

# Scan types whose result is a fingerprint (what software / OS is behind a port).
# Running one after an earlier step is the "fingerprinting after a scan" high rule.
FINGERPRINT_SCAN_TYPES = ("service_version", "os_detect")


# ------------------------------------------------------------------- helpers
def _as_mapping(value: Any) -> Mapping:
    """Return value if it is a mapping, else an empty dict. Keeps every .get() safe."""
    return value if isinstance(value, Mapping) else {}


def _as_list(value: Any) -> list:
    """Return value as a list. Strings and non-iterables become an empty list."""
    if value is None or isinstance(value, (str, bytes, Mapping)):
        return []
    try:
        return list(value)
    except TypeError:
        return []


def _as_int(value: Any) -> int | None:
    """int(value), or None. bool is refused on purpose: True would quietly count as 1."""
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _ints(values: Any) -> set:
    """A set of the whole numbers in values (skips None, text that is not a number, etc.)."""
    result = set()
    for item in _as_list(values):
        number = _as_int(item)
        if number is not None:
            result.add(number)
    return result


def _as_window(value: Any, default: float) -> float:
    """rubric_window_s as a number of seconds, or the default if it is not usable."""
    if isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _findings(state: Any) -> list:
    """state["findings"] as a list of mappings only."""
    items = _as_mapping(state).get("findings")
    return [f for f in _as_list(items) if isinstance(f, Mapping)]


def _steps(state: Any) -> list:
    """state["attack"]["steps"] as a list of mappings only."""
    steps = _as_mapping(_as_mapping(state).get("attack")).get("steps")
    return [s for s in _as_list(steps) if isinstance(s, Mapping)]


def _when(record: Mapping) -> str | None:
    """The time a finding is 'at': last_seen, or first_seen if last_seen is missing.
    Returns None when neither is a valid ISO string, so the caller can skip it."""
    for key in ("last_seen", "first_seen"):
        value = record.get(key)
        if isinstance(value, str):
            try:
                parse_iso(value)     # validates the text; raises ValueError if it is junk
                return value
            except ValueError:
                continue
    return None


def _rubric_settings(cfg: Any) -> tuple[set, set, float]:
    """(scan_gids, scan_sids, window_s) from cfg["response"], or the module defaults.

    cfg is None -> defaults. cfg given but missing a key -> that key's default.
    Frozen configs turn lists into tuples; _ints() accepts both."""
    if cfg is None:
        return set(DEFAULT_SCAN_GIDS), set(DEFAULT_SCAN_SIDS), float(DEFAULT_WINDOW_S)
    section = _as_mapping(_as_mapping(cfg).get("response"))
    gids = _ints(section.get("scan_gids", DEFAULT_SCAN_GIDS))
    sids = _ints(section.get("scan_sids", DEFAULT_SCAN_SIDS))
    window = _as_window(section.get("rubric_window_s", DEFAULT_WINDOW_S), float(DEFAULT_WINDOW_S))
    return gids, sids, window


# ------------------------------------------------------------- rubric pieces
def _linked_scan_type(finding: Mapping, state: Any) -> Any:
    """The scan_type of the attack step this finding is linked to, or None
    (no link, unknown step, or a Scapy step, which has no scan_type)."""
    number = _as_int(finding.get("linked_attack_step"))
    if number is None:
        return None
    for s in _steps(state):
        if _as_int(s.get("step")) == number:
            return _as_mapping(s.get("args")).get("scan_type")
    return None


def _counts_toward_hosts(finding: Mapping, state: Any, scan_gids: set, scan_sids: set) -> bool:
    """True when a finding may count toward the "2+ hosts" high rule: it must be a
    port scan (a scan sid or gid, see _is_scan_finding) and must not come from a
    ping_sweep step.

    WHY: host discovery touches every host by design.  When ICMP findings counted,
    the opening ping_sweep alone (h2 + h3 inside a second) was rated high and the
    attacker was blocked before it scanned a single port (first VM run, Nov 30).
    The ping_sweep check also covers a port_scan sweep alert (gid 122) that the
    sweep itself can trigger."""
    if not _is_scan_finding(finding, scan_gids, scan_sids):
        return False
    return _linked_scan_type(finding, state) != "ping_sweep"


def _hosts_hit(finding: Mapping, state: Any, window_s: float,
               scan_gids: set, scan_sids: set) -> int:
    """How many DISTINCT destinations this finding's source port-scanned within window_s.

    Only findings that pass _counts_toward_hosts() are counted.  If this finding
    does not pass, the answer is just its own destination (at most 1), so it can
    never reach the high threshold on its own.  Otherwise: its own dst, plus the
    dst of every other counting finding with the same src whose time is within
    window_s of this finding's time (either side).  Two alerts to the same dst
    count once.  Findings with a missing or bad time are skipped."""
    dsts = set()
    own_dst = finding.get("dst")
    if own_dst is not None:
        dsts.add(own_dst)
    if not _counts_toward_hosts(finding, state, scan_gids, scan_sids):
        return len(dsts)

    src = finding.get("src")
    anchor = _when(finding)
    if src is None or anchor is None:
        return len(dsts)

    for other in _findings(state):
        if other is finding or other.get("src") != src:
            continue
        if not _counts_toward_hosts(other, state, scan_gids, scan_sids):
            continue
        other_dst = other.get("dst")
        when = _when(other)
        if other_dst is None or when is None:
            continue
        try:
            # seconds_between(a, b) is b - a; abs() makes the window symmetric.
            gap = abs(seconds_between(anchor, when))
        except (TypeError, ValueError):
            continue
        if gap <= window_s:
            dsts.add(other_dst)
    return len(dsts)


def _fingerprint_after_earlier_step(finding: Mapping, state: Any) -> bool:
    """True when the finding's linked step is service_version or os_detect AND an
    earlier step exists.

    Simplification from the brief: 'earlier' means any step with a smaller step
    number, so a first-ever fingerprint step does not count. Step numbers are
    compared as ints, so a missing or odd step number never matches."""
    number = _as_int(finding.get("linked_attack_step"))
    if number is None:
        return False

    steps = _steps(state)
    linked = [s for s in steps if _as_int(s.get("step")) == number]
    if not linked:
        return False

    # The scan_type lives in the step's args (set by the controller from the tool call).
    scan_type = _as_mapping(linked[0].get("args")).get("scan_type")
    if scan_type not in FINGERPRINT_SCAN_TYPES:
        return False

    earlier = [s for s in steps
               if _as_int(s.get("step")) is not None and _as_int(s.get("step")) < number]
    return bool(earlier)


def _is_scan_finding(finding: Mapping, scan_gids: set, scan_sids: set) -> bool:
    """True when the finding's Snort rule is a scan rule (its sid or gid is listed).

    DEPENDENCY ON R1: findings do not carry a gid yet (agents/monitoring/findings.py
    stores only snort_sids). We accept either a 'gid' key or a 'snort_gids' list, so
    this works as soon as R1 adds one of them. Until then, only scan_sids can match."""
    if _ints(finding.get("snort_sids")) & scan_sids:
        return True

    finding_gids = _ints(finding.get("snort_gids"))
    if "gid" in finding:
        finding_gids |= _ints([finding.get("gid")])
    return bool(finding_gids & scan_gids)


# ------------------------------------------------------------------ main entry
def rubric_severity(finding: Mapping, state: Mapping, cfg: Mapping | None = None) -> str:
    """Expected severity for one finding: "high", "medium" or "low". Never raises.

    hosts_hit = distinct dst of SCAN findings (not from a ping_sweep step) from the
                same src within rubric_window_s
    hosts_hit >= 2, or the linked step is service_version / os_detect run after an
        earlier step                                          -> "high"
    a scan rule (gid in scan_gids or sid in scan_sids)        -> "medium"
    else                                                      -> "low"

    cfg is optional. Pass the run's config so the lists and window come from
    config/settings.py; without it, the module DEFAULT_* values are used."""
    own = _as_mapping(finding)
    gids, sids, window_s = _rubric_settings(cfg)

    if _hosts_hit(own, state, window_s, gids, sids) >= 2 or _fingerprint_after_earlier_step(own, state):
        return "high"
    if _is_scan_finding(own, gids, sids):
        return "medium"
    return "low"

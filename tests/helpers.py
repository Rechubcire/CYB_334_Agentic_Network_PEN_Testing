"""
tests/helpers.py — test utilities.

@pending: a test for code that is still a stub SKIPS (instead of failing)
while the function raises NotImplementedError.  The moment the owner
implements it, the test runs for real — no edits to the test needed.
`pytest -rs` lists every pending piece, which doubles as a team TODO board.
"""

from __future__ import annotations

import functools

import pytest


def pending(test_fn):
    @functools.wraps(test_fn)
    def wrapper(*args, **kwargs):
        try:
            return test_fn(*args, **kwargs)
        except NotImplementedError as exc:
            pytest.skip(f"pending: {exc}")
    return wrapper


def scope_state(cidr="10.0.0.0/24", attacker="10.0.0.1", targets=("10.0.0.2", "10.0.0.3")):
    """Minimal state with just the scope block — enough for scope-guard tests."""
    return {"scope": {"allowed_cidr": cidr, "attacker": attacker, "targets": list(targets)}}

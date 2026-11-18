"""
agents/common.py — small helpers shared by the three agents.  (Owner: R4)
"""

from __future__ import annotations

from pathlib import Path


def load_prompt(path: str | Path) -> str:
    """Read a prompt file. Warns (once per load) while it still holds TODO notes,
    so nobody demos with a placeholder prompt by accident."""
    text = Path(path).read_text(encoding="utf-8")
    if text.lstrip().startswith("TODO"):
        print(f"[agents] WARNING: {path} is still a placeholder prompt")
    return text

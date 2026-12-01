"""
Entry point:  sudo .venv/bin/python -m controller [options]      (Owner: R4 · Pseudocode §13.1)

Mininet needs root, so real runs use sudo with the venv's python (sudo drops
your shell's environment, which is why the API key lives in .env).

  --dry-run            fake lab / tools / model: no root, VM or API key needed
  --model dev|demo     the dev (cheap, default) or demo model from .env
  --provider anthropic|groq   override LLM_PROVIDER in .env (groq = free tier, for testing)
  --max-steps N        override limits.max_steps
  --no-response        Response Agent off: alerts recorded, nothing blocked
  --approval ask|deny  deny auto-refuses every approval (unattended/test runs)
  --label              optional LLM labeler for findings
  --save-sample        copy this run into logs/sample_run/ when it ends
  --no-llm-report      skip the Report Writer (on by default: it writes
                       logs/<run_id>_report.html at the end with one extra model call)
  --check-api          preflight makes one tiny API call to prove the key works
"""

from __future__ import annotations

import argparse
import sys


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m controller",
        description="CYB 334 agentic attack -> detect -> respond loop (isolated Mininet lab only).",
    )
    p.add_argument("--dry-run", action="store_true",
                   help="fake lab, tools and model; no root, VM or API key")
    p.add_argument("--model", choices=["dev", "demo"], default="dev",
                   help="which model from .env to use (default: dev)")
    p.add_argument("--provider", choices=["anthropic", "groq"], default=None,
                   help="model provider (default: LLM_PROVIDER in .env, else anthropic)")
    p.add_argument("--max-steps", type=int, default=None, metavar="N",
                   help="attack steps per run (default from config/settings.py)")
    p.add_argument("--no-response", action="store_true",
                   help="Response Agent off (baseline run for the adaptation comparison)")
    p.add_argument("--approval", choices=["ask", "deny"], default="ask",
                   help="ask the operator, or auto-deny every approval")
    p.add_argument("--label", action="store_true",
                   help="label findings with the LLM (optional polish)")
    p.add_argument("--save-sample", action="store_true",
                   help="copy this run into logs/sample_run/")
    # On by default: the HTML report is part of every run.  BooleanOptionalAction
    # (Python 3.9+) gives both --llm-report and --no-llm-report; use the second to
    # skip the extra model call (e.g. short Groq test runs).
    p.add_argument("--llm-report", action=argparse.BooleanOptionalAction, default=True,
                   help="Report Writer agent writes an HTML report at the end (one extra model call)")
    p.add_argument("--check-api", action="store_true",
                   help="preflight makes one tiny API call")
    return p


def cli(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from controller.run import main      # imported late so --help is instant
    return main(args)


if __name__ == "__main__":
    sys.exit(cli())

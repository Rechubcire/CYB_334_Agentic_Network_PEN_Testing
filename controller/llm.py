"""
controller/llm.py — the Claude API client: one call, with retries and a token budget.
(Owner: R4 · Pseudocode §7.1)

Only this module imports `anthropic`, and only when a real call is made, so the
dry run and the unit tests work without the SDK installed.

The model name always comes from cfg["flags"]["model"] (DEV_MODEL or
DEMO_MODEL in .env) — never hard-code a model string anywhere else.
"""

from __future__ import annotations

from typing import Any, Mapping


class BudgetExceeded(Exception):
    """limits.max_tokens_per_run reached — main() stops the run cleanly."""


class LLMUnavailable(Exception):
    """Rate-limited / overloaded / network errors persisted through every retry."""


class LLMFatal(Exception):
    """Invalid key or bad request — retrying will not help."""


MAX_ATTEMPTS = 3

_client = None


def make_client(cfg: Mapping[str, Any]):
    """Create (once) and return the anthropic client."""
    global _client
    if _client is None:
        try:
            import anthropic  # type: ignore
        except ImportError as exc:
            raise LLMFatal("anthropic SDK not installed: .venv/bin/pip install -r requirements.txt") from exc
        _client = anthropic.Anthropic(api_key=cfg["secrets"]["anthropic_api_key"])
    return _client


def ping(cfg: Mapping[str, Any]) -> str:
    """Tiny API call used by `preflight --check-api` to prove key + network work."""
    client = make_client(cfg)
    reply = client.messages.create(
        model=cfg["flags"]["model"],
        max_tokens=8,
        messages=[{"role": "user", "content": "Reply with the word ready."}],
    )
    return "".join(getattr(b, "text", "") for b in reply.content)


# ------------------------------------------------------------------- TODO (R4)
def call_model(cfg: Mapping[str, Any], agent: str, system_prompt: str,
               tools: list[dict], messages: list[dict], state: dict) -> Any:
    """Send one Messages API request and return the response object.

    Pseudocode §7.1:
      - IF tokens_in + tokens_out >= limits.max_tokens_per_run: raise BudgetExceeded
      - up to MAX_ATTEMPTS tries:
          send (model, system, tools, messages, max_tokens=limits.max_output_tokens)
          add usage.input_tokens / output_tokens to state["counters"]; counters.llm_calls += 1
          log_event("llm_call", agent, model=..., tokens_in=..., tokens_out=...,
                    stop_reason=..., attempt=...)
          return response
        on anthropic.RateLimitError / InternalServerError (overloaded) / APIConnectionError /
           APITimeoutError: sleep 2**attempt (2, 4, 8) and retry
        on AuthenticationError / BadRequestError: log error, raise LLMFatal
      - after the last attempt: log error, raise LLMUnavailable

    In --dry-run the controller passes a FakeLLM instead (tests/fakes.py), so
    keep the "send" step behind one small function that can be swapped.
    """
    raise NotImplementedError("TODO(R4): call_model — Pseudocode §7.1")

"""
controller/llm.py — the Claude API client: one call, with retries and a token budget.
(Owner: R4 · Pseudocode §7.1)

Only this module imports `anthropic`, and only when a real call is made, so the
dry run and the unit tests work without the SDK installed.

The model name always comes from cfg["flags"]["model"] (DEV_MODEL or
DEMO_MODEL in .env) — never hard-code a model string anywhere else.
"""

from __future__ import annotations

import time
from typing import Any, Mapping

from controller.log import log_event


class BudgetExceeded(Exception):
    """limits.max_tokens_per_run reached — main() stops the run cleanly."""


class LLMUnavailable(Exception):
    """Rate-limited / overloaded / network errors persisted through every retry."""


class LLMFatal(Exception):
    """Invalid key or bad request — retrying will not help."""


MAX_ATTEMPTS = 3
REQUEST_TIMEOUT_S = 60

_client = None


def make_client(cfg: Mapping[str, Any]):
    """Create (once) and return the anthropic client.

    max_retries=0: the SDK retries on its own by default, which would stack on
    top of OUR retry loop (3 x 3 = 9 requests, all counted against the budget
    and the rate limit).  We retry in one place only: call_model().
    """
    global _client
    if _client is None:
        try:
            import anthropic  # type: ignore
        except ImportError as exc:
            raise LLMFatal("anthropic SDK not installed: .venv/bin/pip install -r requirements.txt") from exc
        _client = anthropic.Anthropic(api_key=cfg["secrets"]["anthropic_api_key"],
                                      max_retries=0, timeout=REQUEST_TIMEOUT_S)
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


def _send(cfg: Mapping[str, Any], system_prompt: str, tools: list[dict],
          messages: list[dict], max_tokens: int | None = None,
          timeout_s: float | None = None) -> Any:
    """The one place that talks to the network — small on purpose so a test
    can swap it out (monkeypatch controller.llm._send)."""
    kwargs: dict[str, Any] = {
        "model": cfg["flags"]["model"],
        "max_tokens": int(max_tokens or cfg["limits"]["max_output_tokens"]),
        "system": system_prompt,
        "messages": messages,
    }
    if tools:
        kwargs["tools"] = tools
    if timeout_s:
        kwargs["timeout"] = timeout_s          # per-request override of REQUEST_TIMEOUT_S
    return make_client(cfg).messages.create(**kwargs)


def call_model(cfg: Mapping[str, Any], agent: str, system_prompt: str,
               tools: list[dict], messages: list[dict], state: dict,
               max_tokens: int | None = None, timeout_s: float | None = None) -> Any:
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

    max_tokens / timeout_s: optional per-call overrides.  The three loop agents
    use the defaults (limits.max_output_tokens, REQUEST_TIMEOUT_S); the end-of-run
    Report Writer needs a longer reply and more time (settings "report").
    """
    counters = state["counters"]
    budget = cfg["limits"]["max_tokens_per_run"]
    used = counters["tokens_in"] + counters["tokens_out"]
    if used >= budget:
        log_event("error", agent, where="llm", message=f"token budget used up ({used} >= {budget})")
        raise BudgetExceeded(f"{used} tokens used, budget is {budget}")

    try:
        import anthropic  # type: ignore
    except ImportError as exc:
        raise LLMFatal("anthropic SDK not installed: .venv/bin/pip install -r requirements.txt") from exc

    # Worth retrying: the service is busy or the network hiccuped.
    # APITimeoutError is a kind of APIConnectionError; 5xx incl. 529 "overloaded"
    # arrive as InternalServerError.
    retryable = (anthropic.RateLimitError, anthropic.InternalServerError,
                 anthropic.APIConnectionError, anthropic.APITimeoutError)
    # Retrying cannot help: bad key, no permission, or a request the API rejects.
    fatal = (anthropic.AuthenticationError, anthropic.PermissionDeniedError,
             anthropic.BadRequestError, anthropic.NotFoundError)

    last_error: Exception | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = _send(cfg, system_prompt, tools, messages, max_tokens, timeout_s)
        except fatal as exc:
            log_event("error", agent, where="llm", message=f"{type(exc).__name__}: {exc}")
            raise LLMFatal(f"{type(exc).__name__}: {exc}") from exc
        except retryable as exc:
            last_error = exc
            log_event("error", agent, where="llm", attempt=attempt,
                      message=f"{type(exc).__name__}: {exc}")
            if attempt < MAX_ATTEMPTS:
                time.sleep(2 ** attempt)      # 2 s, then 4 s (never after the last try)
            continue

        usage = getattr(response, "usage", None)
        tokens_in = int(getattr(usage, "input_tokens", 0) or 0)
        tokens_out = int(getattr(usage, "output_tokens", 0) or 0)
        counters["tokens_in"] += tokens_in
        counters["tokens_out"] += tokens_out
        counters["llm_calls"] += 1
        log_event("llm_call", agent, model=cfg["flags"]["model"], tokens_in=tokens_in,
                  tokens_out=tokens_out, stop_reason=getattr(response, "stop_reason", None),
                  attempt=attempt)
        return response

    log_event("error", agent, where="llm",
              message=f"LLM unavailable after {MAX_ATTEMPTS} attempts: {last_error}")
    raise LLMUnavailable(f"LLM unavailable after {MAX_ATTEMPTS} attempts")

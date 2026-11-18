"""
controller/llm.py — the model client: one call, with retries and a token budget.
(Owner: R4 · Pseudocode §7.1)

Two providers, picked by LLM_PROVIDER in .env (or --provider):

  anthropic  the default, used for the recorded and live demo
  groq       free tier (rate-limited), for testing the loop without paying

Everything outside this module speaks ONE message format: the Anthropic
Messages format (content blocks of type text / tool_use / tool_result, a
stop_reason, usage.input_tokens / output_tokens).  For Groq, _send_groq()
translates the request into Groq's OpenAI-style chat format and translates the
reply back, so agent_loop.py, the agents and the tests never know which
provider answered.

Only this module imports an SDK, and only when a real call is made, so the dry
run and the unit tests work without either SDK installed.

The model name always comes from cfg["flags"]["model"] (DEV_MODEL / DEMO_MODEL,
or GROQ_DEV_MODEL / GROQ_DEMO_MODEL, in .env) — never hard-code a model string.
"""

from __future__ import annotations

import json
import re
import time
from types import SimpleNamespace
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

PROVIDERS = ("anthropic", "groq")
SDK_PACKAGE = {"anthropic": "anthropic", "groq": "groq"}

_clients: dict[str, Any] = {}      # one client per provider, created on first use


# ------------------------------------------------------------------ helpers
def provider_of(cfg: Mapping[str, Any]) -> str:
    return cfg["flags"].get("provider", "anthropic")


def _sdk(provider: str):
    """Import the provider's SDK, or explain how to install it."""
    try:
        return __import__(SDK_PACKAGE[provider])
    except ImportError as exc:
        raise LLMFatal(f"{SDK_PACKAGE[provider]} SDK not installed: "
                       ".venv/bin/pip install -r requirements.txt") from exc


def _field(obj: Any, name: str) -> Any:
    """Read a field from an SDK object or a plain dict (the loop stores both)."""
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


def make_client(cfg: Mapping[str, Any]):
    """Create (once per provider) and return the SDK client.

    max_retries=0: the SDKs retry on their own by default, which would stack on
    top of OUR retry loop (3 x 3 = 9 requests, all counted against the budget
    and the rate limit).  We retry in one place only: call_model().
    """
    provider = provider_of(cfg)
    if provider not in _clients:
        sdk = _sdk(provider)
        cls = sdk.Groq if provider == "groq" else sdk.Anthropic
        _clients[provider] = cls(api_key=cfg["secrets"][f"{provider}_api_key"],
                                 max_retries=0, timeout=REQUEST_TIMEOUT_S)
    return _clients[provider]


def ping(cfg: Mapping[str, Any]) -> str:
    """Tiny API call used by `preflight --check-api` to prove key + network work."""
    reply = _send(cfg, "", [], [{"role": "user", "content": "Reply with the word ready."}],
                  max_tokens=64)
    return "".join(_field(b, "text") or "" for b in reply.content if _field(b, "type") == "text")


# ------------------------------------------------------------------ anthropic
def _send_anthropic(cfg: Mapping[str, Any], system_prompt: str, tools: list[dict],
                    messages: list[dict], max_tokens: int | None,
                    timeout_s: float | None) -> Any:
    kwargs: dict[str, Any] = {
        "model": cfg["flags"]["model"],
        "max_tokens": int(max_tokens or cfg["limits"]["max_output_tokens"]),
        "messages": messages,
    }
    if system_prompt:
        kwargs["system"] = system_prompt
    if tools:
        kwargs["tools"] = tools
    if timeout_s:
        kwargs["timeout"] = timeout_s          # per-request override of REQUEST_TIMEOUT_S
    return make_client(cfg).messages.create(**kwargs)


# ---------------------------------------------------------------------- groq
# Groq speaks the OpenAI chat format.  The three functions below are the whole
# translation; each direction is tested on its own in tests/test_groq.py.
_FINISH_TO_STOP = {"tool_calls": "tool_use", "length": "max_tokens", "stop": "end_turn"}
_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)


def to_openai_tools(tools: list[dict]) -> list[dict]:
    """{name, description, input_schema} -> {type: function, function: {name, description, parameters}}"""
    return [{"type": "function",
             "function": {"name": t["name"], "description": t.get("description", ""),
                          "parameters": t.get("input_schema") or {"type": "object", "properties": {}}}}
            for t in tools]


def to_openai_messages(system_prompt: str, messages: list[dict]) -> list[dict]:
    """Anthropic-style conversation -> OpenAI-style message list.

    assistant blocks: text -> content; tool_use -> tool_calls (arguments as a JSON string)
    user blocks:      tool_result -> one {role: tool, tool_call_id} message each
                      (is_error results start with "ERROR: " — the format has no flag);
                      text -> a user message AFTER the tool messages, because tool
                      messages must come straight after the assistant's tool_calls.
    """
    out: list[dict] = [{"role": "system", "content": system_prompt}] if system_prompt else []
    for message in messages:
        role, content = message["role"], message["content"]
        if isinstance(content, str):
            out.append({"role": role, "content": content})
            continue
        if role == "assistant":
            texts, calls = [], []
            for block in content:
                kind = _field(block, "type")
                if kind == "text":
                    texts.append(_field(block, "text") or "")
                elif kind == "tool_use":
                    calls.append({"id": _field(block, "id"), "type": "function",
                                  "function": {"name": _field(block, "name"),
                                               "arguments": json.dumps(_field(block, "input") or {})}})
            entry: dict[str, Any] = {"role": "assistant"}
            text = "\n".join(t for t in texts if t)
            if text or not calls:              # content may be left out when there are tool_calls
                entry["content"] = text
            if calls:
                entry["tool_calls"] = calls
            out.append(entry)
        else:
            texts = []
            for block in content:
                kind = _field(block, "type")
                if kind == "tool_result":
                    body = _field(block, "content")
                    body = body if isinstance(body, str) else json.dumps(body, default=str)
                    if _field(block, "is_error"):
                        body = "ERROR: " + body
                    out.append({"role": "tool", "tool_call_id": _field(block, "tool_use_id"),
                                "content": body})
                elif kind == "text":
                    texts.append(_field(block, "text") or "")
            if texts:
                out.append({"role": "user", "content": "\n".join(texts)})
    return out


def from_openai_response(response: Any) -> SimpleNamespace:
    """OpenAI-style completion -> an object shaped like an Anthropic Message.

    Text comes first so agent_loop's "text before the first tool call" (the
    attack step's reason) still works.  Tool-call arguments that are not valid
    JSON are passed on as {"_unparsed": "..."}: execute() then refuses them as
    bad arguments and the model gets told why, instead of the run crashing.
    """
    choice = response.choices[0]
    message = choice.message
    blocks: list[SimpleNamespace] = []
    text = _THINK.sub("", message.content or "").strip()     # some models leak <think> blocks
    if text:
        blocks.append(SimpleNamespace(type="text", text=text))
    for call in message.tool_calls or []:
        raw = call.function.arguments or "{}"
        try:
            args = json.loads(raw)
        except ValueError:
            args = None
        if not isinstance(args, dict):
            args = {"_unparsed": raw}
        blocks.append(SimpleNamespace(type="tool_use", id=call.id, name=call.function.name, input=args))
    usage = response.usage
    return SimpleNamespace(
        content=blocks,
        stop_reason=_FINISH_TO_STOP.get(choice.finish_reason, choice.finish_reason),
        usage=SimpleNamespace(input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
                              output_tokens=getattr(usage, "completion_tokens", 0) or 0),
        model=getattr(response, "model", None),
    )


def _send_groq(cfg: Mapping[str, Any], system_prompt: str, tools: list[dict],
               messages: list[dict], max_tokens: int | None,
               timeout_s: float | None) -> SimpleNamespace:
    groq_cfg = cfg["llm"]["groq"]
    model = cfg["flags"]["model"]
    kwargs: dict[str, Any] = {
        "model": model,
        "messages": to_openai_messages(system_prompt, messages),
        # Groq's own default for the loop agents: reasoning models (gpt-oss)
        # count their hidden reasoning in this limit, so 1024 is too tight.
        "max_completion_tokens": int(max_tokens or groq_cfg["max_output_tokens"]),
    }
    if tools:
        kwargs["tools"] = to_openai_tools(tools)
        kwargs["tool_choice"] = "auto"
    if model.startswith("openai/gpt-oss") and groq_cfg.get("reasoning_effort"):
        kwargs["reasoning_effort"] = groq_cfg["reasoning_effort"]   # only these models accept it
    if timeout_s:
        kwargs["timeout"] = timeout_s
    return from_openai_response(make_client(cfg).chat.completions.create(**kwargs))


# --------------------------------------------------------------------- send
def _send(cfg: Mapping[str, Any], system_prompt: str, tools: list[dict],
          messages: list[dict], max_tokens: int | None = None,
          timeout_s: float | None = None) -> Any:
    """The one place that talks to the network — small on purpose so a test
    can swap it out (monkeypatch controller.llm._send)."""
    if provider_of(cfg) == "groq":
        return _send_groq(cfg, system_prompt, tools, messages, max_tokens, timeout_s)
    return _send_anthropic(cfg, system_prompt, tools, messages, max_tokens, timeout_s)


# --------------------------------------------------------------- error kinds
def _error_classes(sdk: Any) -> tuple[tuple, tuple]:
    """(retryable, fatal) exception classes.  Both SDKs use the same names.
    Retryable: the service is busy or the network hiccuped (APITimeoutError is
    a kind of APIConnectionError; 5xx incl. 529 "overloaded" arrive as
    InternalServerError).  Fatal: retrying cannot help — bad key, no access,
    a request the API rejects, and any other HTTP error (e.g. Groq's 413 when
    one request is bigger than the free tier's tokens-per-minute)."""
    def pick(*names: str) -> tuple:
        return tuple(c for c in (getattr(sdk, n, None) for n in names) if isinstance(c, type))
    retryable = pick("RateLimitError", "InternalServerError", "APIConnectionError", "APITimeoutError")
    fatal = pick("AuthenticationError", "PermissionDeniedError", "BadRequestError", "NotFoundError",
                 "UnprocessableEntityError", "APIStatusError")
    return retryable, fatal


def _retry_after(exc: Exception) -> float | None:
    """Seconds from a 429's retry-after header, if the provider sent one."""
    headers = getattr(getattr(exc, "response", None), "headers", None)
    try:
        value = headers.get("retry-after") if headers is not None else None
        return float(value) if value is not None else None
    except (TypeError, ValueError, AttributeError):
        return None


def _is_bad_tool_call(provider: str, exc: Exception) -> bool:
    """Groq answers 400 "tool_use_failed" when the model itself wrote a broken
    tool call.  That is the model's mistake, not ours: asking again usually works."""
    return provider == "groq" and "tool_use_failed" in str(exc)


# --------------------------------------------------------------- call_model
def call_model(cfg: Mapping[str, Any], agent: str, system_prompt: str,
               tools: list[dict], messages: list[dict], state: dict,
               max_tokens: int | None = None, timeout_s: float | None = None) -> Any:
    """Send one request and return an Anthropic-shaped response object.

    Pseudocode §7.1:
      - IF tokens_in + tokens_out >= limits.max_tokens_per_run: raise BudgetExceeded
      - up to MAX_ATTEMPTS tries:
          send (model, system, tools, messages, max_tokens=limits.max_output_tokens)
          add usage.input_tokens / output_tokens to state["counters"]; counters.llm_calls += 1
          log_event("llm_call", agent, model=..., tokens_in=..., tokens_out=...,
                    stop_reason=..., attempt=...)
          return response
        on RateLimitError / InternalServerError (overloaded) / APIConnectionError /
           APITimeoutError: sleep 2**attempt (2, 4, 8) and retry
        on AuthenticationError / BadRequestError: log error, raise LLMFatal
      - after the last attempt: log error, raise LLMUnavailable

    Beyond the pseudocode:
      * A rate-limit answer's retry-after header is honored (Groq's free tier
        sends one when a per-minute limit is hit).  If it asks for longer than
        llm.max_rate_limit_wait_s (e.g. the daily limit is used up), we stop
        with LLMUnavailable at once instead of sleeping for hours.
      * Groq's "tool_use_failed" is retried like a busy server.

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

    provider = provider_of(cfg)
    retryable, fatal = _error_classes(_sdk(provider))
    max_wait = cfg.get("llm", {}).get("max_rate_limit_wait_s", 90)

    last_error: Exception | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = _send(cfg, system_prompt, tools, messages, max_tokens, timeout_s)
        except retryable + fatal as exc:
            # retryable is checked first: RateLimitError is also an APIStatusError
            if not isinstance(exc, retryable) and not _is_bad_tool_call(provider, exc):
                log_event("error", agent, where="llm", message=f"{type(exc).__name__}: {exc}")
                raise LLMFatal(f"{type(exc).__name__}: {exc}") from exc
            last_error = exc
            wait = max(2 ** attempt, _retry_after(exc) or 0)
            log_event("error", agent, where="llm", attempt=attempt, wait_s=wait,
                      message=f"{type(exc).__name__}: {exc}")
            if wait > max_wait:
                raise LLMUnavailable(f"{provider} rate limit: retry after {wait:.0f} s "
                                     "(daily limit used up?)") from exc
            if attempt < MAX_ATTEMPTS:
                time.sleep(wait)              # 2 s, then 4 s, or what retry-after asks
            continue

        usage = getattr(response, "usage", None)
        tokens_in = int(getattr(usage, "input_tokens", 0) or 0)
        tokens_out = int(getattr(usage, "output_tokens", 0) or 0)
        counters["tokens_in"] += tokens_in
        counters["tokens_out"] += tokens_out
        counters["llm_calls"] += 1
        log_event("llm_call", agent, provider=provider, model=cfg["flags"]["model"],
                  tokens_in=tokens_in, tokens_out=tokens_out,
                  stop_reason=getattr(response, "stop_reason", None), attempt=attempt)
        return response

    log_event("error", agent, where="llm",
              message=f"LLM unavailable after {MAX_ATTEMPTS} attempts: {last_error}")
    raise LLMUnavailable(f"LLM unavailable after {MAX_ATTEMPTS} attempts")


# Eric was here
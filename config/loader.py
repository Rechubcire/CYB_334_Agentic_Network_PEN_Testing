"""
config/loader.py — load_config(): settings + .env + command line → one
validated, read-only config.  (Owner: R4 · Pseudocode §3.1)

Fail fast: every check runs before the lab, Snort or the API are touched, so a
typo in settings.py can never turn into a scan against the wrong address.
"""

from __future__ import annotations

import copy
import ipaddress
import os
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from config.settings import PROBE_TYPES, SCAN_TYPES, SETTINGS

ENV_KEYS = ("LLM_PROVIDER",
            "ANTHROPIC_API_KEY", "DEV_MODEL", "DEMO_MODEL",
            "GROQ_API_KEY", "GROQ_DEV_MODEL", "GROQ_DEMO_MODEL")

# Which .env names each provider reads.  LLM_PROVIDER (or --provider) picks one;
# the other provider's settings can stay filled in, so switching is one word.
PROVIDER_ENV = {
    "anthropic": {"key": "ANTHROPIC_API_KEY", "dev": "DEV_MODEL", "demo": "DEMO_MODEL"},
    "groq":      {"key": "GROQ_API_KEY", "dev": "GROQ_DEV_MODEL", "demo": "GROQ_DEMO_MODEL"},
}


class ConfigError(Exception):
    """Raised when the config fails a check. main() turns it into a clean abort."""


# --------------------------------------------------------------------- helpers
def read_env_file(path: str | Path) -> dict[str, str]:
    """Read KEY=VALUE pairs from .env without touching os.environ.

    Uses python-dotenv when installed; falls back to a tiny parser so the
    dry run and the tests work on a laptop without the venv.
    Real environment variables fill in anything the file leaves out (useful in
    CI; under sudo the environment is mostly empty, which is why .env exists).
    """
    values: dict[str, str] = {}
    path = Path(path)
    if path.exists():
        try:
            from dotenv import dotenv_values  # type: ignore
            values = {k: (v or "") for k, v in dotenv_values(path).items()}
        except ImportError:
            for line in path.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                val = val.split(" #", 1)[0].strip().strip('"').strip("'")
                values[key.strip()] = val
    for key in ENV_KEYS:
        if not values.get(key) and os.environ.get(key):
            values[key] = os.environ[key]
    return values


def _freeze(obj: Any) -> Any:
    """Recursively turn dicts into read-only mappings and lists into tuples."""
    if isinstance(obj, dict):
        return MappingProxyType({k: _freeze(v) for k, v in obj.items()})
    if isinstance(obj, list):
        return tuple(_freeze(v) for v in obj)
    return obj


def _arg(cli_args: Any, name: str, default: Any = None) -> Any:
    """Read an attribute from an argparse Namespace (or None) safely."""
    return getattr(cli_args, name, default) if cli_args is not None else default


# ----------------------------------------------------------------- load_config
def load_config(cli_args: Any = None, env_file: str | Path | None = None) -> Mapping[str, Any]:
    """Build the run's config.

    Order: settings.py defaults → .env → command-line overrides → checks.
    Returns a read-only nested mapping: cfg["lab"]["cidr"], cfg["flags"]["model"], ...
    Raises ConfigError naming the first check that failed.
    """
    cfg: dict[str, Any] = copy.deepcopy(SETTINGS)
    cfg["scan_types"] = copy.deepcopy(SCAN_TYPES)
    cfg["probe_types"] = dict(PROBE_TYPES)

    env = read_env_file(env_file or cfg["paths"]["env_file"])
    dry_run = bool(_arg(cli_args, "dry_run", False))

    # --- command-line overlay (controller/__main__.py defines these flags)
    max_steps = _arg(cli_args, "max_steps")
    if max_steps is not None:
        cfg["limits"]["max_steps"] = int(max_steps)

    provider = (_arg(cli_args, "provider") or env.get("LLM_PROVIDER") or "anthropic").strip().lower()
    if provider not in PROVIDER_ENV:
        raise ConfigError(f"LLM_PROVIDER must be one of {sorted(PROVIDER_ENV)}, not {provider!r}")
    names = PROVIDER_ENV[provider]

    model_choice = _arg(cli_args, "model", "dev") or "dev"
    model = env.get(names["demo"] if model_choice == "demo" else names["dev"], "")
    if dry_run and not model:
        model = "fake-model"           # the dry run never calls the API

    cfg["monitoring"]["label_with_llm"] = bool(_arg(cli_args, "label", False))
    cfg["flags"] = {
        "provider": provider,
        "model": model,
        "model_choice": model_choice,
        "response_enabled": not bool(_arg(cli_args, "no_response", False)),
        "approval_mode": _arg(cli_args, "approval", "ask") or "ask",
        "dry_run": dry_run,
        "save_sample": bool(_arg(cli_args, "save_sample", False)),
        "check_api": bool(_arg(cli_args, "check_api", False)),
        "llm_report": bool(_arg(cli_args, "llm_report", False)),
    }

    # The keys are kept out of the frozen config's normal sections so nothing
    # prints them by accident; the LLM client and the redactors read them here.
    # Both are loaded (if present) so both are always redacted, whichever is in use.
    cfg["secrets"] = {"anthropic_api_key": env.get("ANTHROPIC_API_KEY", ""),
                      "groq_api_key": env.get("GROQ_API_KEY", "")}

    _check(cfg)
    return _freeze(cfg)


def all_secrets(cfg: Mapping[str, Any]) -> list[str]:
    """Every API key in the config — for the log redactor and the sample-run copy."""
    return [v for v in cfg.get("secrets", {}).values() if v]


def _check(cfg: dict[str, Any]) -> None:
    """Every check from Pseudocode §3.1. Raise on the first failure."""
    lab = cfg["lab"]
    try:
        net = ipaddress.IPv4Network(lab["cidr"], strict=True)
    except ValueError as exc:
        raise ConfigError(f"lab.cidr does not parse as an IPv4 network: {exc}") from exc

    def inside(ip: str, what: str) -> None:
        try:
            if ipaddress.IPv4Address(ip) not in net:
                raise ConfigError(f"{what} {ip} is outside lab.cidr {net}")
        except ipaddress.AddressValueError as exc:
            raise ConfigError(f"{what} {ip!r} is not an IPv4 address") from exc

    inside(lab["attacker"], "lab.attacker")
    if not lab["targets"]:
        raise ConfigError("lab.targets is empty")
    for target in lab["targets"]:
        inside(target, "lab.targets entry")
    if lab["attacker"] in lab["targets"]:
        raise ConfigError("lab.attacker must not also be a target")

    provider = cfg["flags"]["provider"]
    names = PROVIDER_ENV[provider]
    if not cfg["flags"]["model"]:
        which = names["demo"] if cfg["flags"]["model_choice"] == "demo" else names["dev"]
        raise ConfigError(f"no model name: set {which} in .env")
    if not cfg["flags"]["dry_run"] and not cfg["secrets"][f"{provider}_api_key"]:
        raise ConfigError(f"{names['key']} is empty: fill in .env (copy .env.example)")
    if cfg["flags"]["approval_mode"] not in ("ask", "deny"):
        raise ConfigError("approval mode must be 'ask' or 'deny'")

    for name, spec in cfg["scan_types"].items():
        if not spec.get("flags"):
            raise ConfigError(f"scan type {name} has no flags")
        if spec.get("timeout_key") not in cfg["timeouts"]:
            raise ConfigError(f"scan type {name} has no valid timeout_key")
    for name in cfg["approval"]["intrusive_scan_types"]:
        if name not in cfg["scan_types"]:
            raise ConfigError(f"approval.intrusive_scan_types names unknown scan type {name}")

    if cfg["limits"]["max_steps"] < 1:
        raise ConfigError("limits.max_steps must be at least 1")

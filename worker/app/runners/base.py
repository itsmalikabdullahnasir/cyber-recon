"""What the engine hands a scan module, and what a module hands back.

Imports nothing from the app on purpose, so any runner can use it without a
circular import.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path


def _deny(_name: str) -> bool:
    return False


def _deny_at(_name: str, _ips) -> bool:
    return False


def _not_cancelled() -> bool:
    return False


@dataclass
class Ctx:
    """The scan so far. Built by the engine; modules must not change it."""

    domain: str | None = None
    apex: str | None = None
    kind: str = "domain"  # "domain" | "ip"
    probes: dict[str, dict] = field(default_factory=dict)  # name -> httpx probe
    subs: dict[str, dict] = field(default_factory=dict)  # name -> current row
    hosts: dict[str, dict] = field(default_factory=dict)  # ip -> current row
    endpoints: list[dict] = field(default_factory=list)
    # Is this name or IP on the allowlist? Defaults to "no", so a forgotten
    # argument can never widen the scope.
    allowed: Callable[[str], bool] = _deny
    # May this name be contacted at exactly these addresses?
    allowed_at: Callable[[str, list[str]], bool] = _deny_at
    cancelled: Callable[[], bool] = _not_cancelled
    # The scan's own folder. Modules that start a program need it; None = do without.
    workdir: Path | None = None
    # What fingerprinting concluded about the stack (SPA, CMS, API, WAF), so a module
    # can adapt. None until fingerprinting has run. Typed loosely to keep base.py
    # import-free; it is an app.strategy.Strategy.
    strategy: object | None = None


@dataclass
class Result:
    """What one module run produced.

    finding:   title (stable: no counts or dates), severity, evidence,
               remediation, tag; optional key, affected_url, host, ip, cve_id,
               cwe, verification.
    endpoint:  url, kind; optional method, params, status, source.
    subdomain: name, source.
    """

    findings: list[dict] = field(default_factory=list)
    subdomains: list[dict] = field(default_factory=list)
    endpoints: list[dict] = field(default_factory=list)
    hosts: dict[str, dict] = field(default_factory=dict)
    info: dict = field(default_factory=dict)
    error: str | None = None  # a partial failure worth showing

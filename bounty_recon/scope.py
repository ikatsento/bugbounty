"""Hard scope enforcement — the safety core of the tool.

Nothing in this package is allowed to touch a target that the loaded
:class:`Scope` does not explicitly permit. Recon and scan modules MUST
route every outbound target through :meth:`Scope.allows` (or the
convenience :func:`guard`) before making a request.

A scope file is a simple text file, one rule per line::

    # comment
    example.com            # host + all sub-domains (implicit wildcard off)
    *.example.com          # explicit wildcard: any sub-domain
    api.example.com        # exact host
    !admin.example.com     # exclusion (takes precedence over any include)
    https://example.com/*  # URL prefix rule
    203.0.113.0/24         # CIDR range

Matching rules:
  * Exclusions (``!``) always win.
  * A bare ``example.com`` matches that apex AND its sub-domains.
  * ``*.example.com`` matches sub-domains only (not the apex).
  * IPs are matched against CIDR rules.
  * If NO include rule matches, the target is OUT of scope. There is no
    implicit "allow all" — an empty scope allows nothing.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


class ScopeError(RuntimeError):
    """Raised when an out-of-scope target is used where a scope is active."""


def _host_of(target: str) -> str:
    """Extract a bare hostname/IP from a host, URL or host:port string."""
    t = target.strip()
    if "://" in t:
        t = urlsplit(t).hostname or ""
    else:
        # strip any path / port
        t = t.split("/", 1)[0].split(":", 1)[0]
    return t.lower().rstrip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass
class _Rule:
    raw: str
    exclude: bool = False
    wildcard: bool = False          # *.example.com  (sub-domains only)
    host: str | None = None         # example.com / api.example.com
    cidr: ipaddress._BaseNetwork | None = None
    url_prefix: str | None = None

    def matches(self, target: str) -> bool:
        if self.url_prefix is not None:
            return target.lower().startswith(self.url_prefix.lower())
        host = _host_of(target)
        if not host:
            return False
        if self.cidr is not None:
            if not _is_ip(host):
                return False
            return ipaddress.ip_address(host) in self.cidr
        if self.host is None:
            return False
        if self.wildcard:
            # sub-domains only, NOT the apex
            return host.endswith("." + self.host)
        # bare host rule: apex + sub-domains
        return host == self.host or host.endswith("." + self.host)


@dataclass
class Scope:
    """A loaded set of in-scope / out-of-scope rules."""

    rules: list[_Rule] = field(default_factory=list)
    source: str = "<empty>"

    # ----- construction -------------------------------------------------
    @classmethod
    def from_lines(cls, lines, source: str = "<lines>") -> "Scope":
        rules: list[_Rule] = []
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            rules.append(cls._parse_rule(line))
        return cls(rules=rules, source=source)

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        p = Path(path)
        text = p.read_text(encoding="utf-8", errors="replace")
        return cls.from_lines(text.splitlines(), source=str(p))

    @staticmethod
    def _parse_rule(token: str) -> _Rule:
        exclude = token.startswith("!")
        if exclude:
            token = token[1:].strip()

        # A URL rule is anything carrying a scheme. Trailing '*' is a prefix glob.
        if "://" in token:
            prefix = token[:-1] if token.endswith("*") else token
            return _Rule(raw=token, exclude=exclude, url_prefix=prefix)

        # CIDR / IP
        if re.search(r"/\d{1,3}$", token) or _is_ip(token):
            try:
                net = ipaddress.ip_network(token, strict=False)
                return _Rule(raw=token, exclude=exclude, cidr=net)
            except ValueError:
                pass

        if token.startswith("*."):
            return _Rule(raw=token, exclude=exclude, wildcard=True,
                         host=token[2:].lower().rstrip("."))
        return _Rule(raw=token, exclude=exclude, host=token.lower().rstrip("."))

    # ----- queries ------------------------------------------------------
    @property
    def is_empty(self) -> bool:
        return not self.rules

    @property
    def includes(self) -> list[_Rule]:
        return [r for r in self.rules if not r.exclude]

    @property
    def excludes(self) -> list[_Rule]:
        return [r for r in self.rules if r.exclude]

    def allows(self, target: str) -> bool:
        """True iff *target* is in scope. Empty scope allows nothing."""
        if not target:
            return False
        if any(r.matches(target) for r in self.excludes):
            return False
        return any(r.matches(target) for r in self.includes)

    def reason(self, target: str) -> str:
        """Human-readable explanation of an allow/deny decision."""
        for r in self.excludes:
            if r.matches(target):
                return f"excluded by rule '!{r.raw}'"
        for r in self.includes:
            if r.matches(target):
                return f"allowed by rule '{r.raw}'"
        return "no matching include rule (default-deny)"

    def filter(self, targets):
        """Yield only the in-scope members of *targets*."""
        for t in targets:
            if self.allows(t):
                yield t


# A module-level active scope lets deep call-stacks guard themselves
# without threading the Scope object through every function signature.
_ACTIVE: Scope | None = None


def set_active(scope: Scope | None) -> None:
    global _ACTIVE
    _ACTIVE = scope


def active() -> Scope | None:
    return _ACTIVE


def guard(target: str) -> str:
    """Return *target* if in scope, else raise :class:`ScopeError`.

    If no scope is active this is a no-op (returns the target) — callers
    that must *require* a scope should check :func:`active` first. The CLI
    always installs a scope, so in normal operation this always enforces.
    """
    scope = _ACTIVE
    if scope is None:
        return target
    if not scope.allows(target):
        raise ScopeError(f"out-of-scope target {target!r}: {scope.reason(target)}")
    return target

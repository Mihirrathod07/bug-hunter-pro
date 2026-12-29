"""Scope validation engine — proper wildcard/CIDR/deny rules.

Rule types:
  exact    — example.com (exact match only)
  wildcard — *.example.com (subdomains only, NOT the root)
  cidr     — 10.0.0.0/8 (IP range matching)
  regex    — ^api\d+\.example\.com$

Evaluation:
  1. Deny rules FIRST (any match → deny)
  2. Allow rules (any match → allow)
  3. Default → deny (no match → not in scope)
"""
import ipaddress
import re
from dataclasses import dataclass
from typing import Literal

RuleType = Literal["exact", "wildcard", "cidr", "regex"]
Action = Literal["allow", "deny"]


@dataclass
class ScopeRule:
    """Single scope rule."""
    rule_type: str  # exact|wildcard|cidr|regex
    pattern: str
    action: str     # allow|deny
    priority: int = 100
    notes: str = ""


def normalize_hostname(hostname: str) -> str:
    """Canonical lowercase hostname (strips trailing dot, whitespace)."""
    if not hostname or not isinstance(hostname, str):
        return ""
    return hostname.strip().lower().rstrip(".")


def _match_exact(hostname: str, pattern: str) -> bool:
    return hostname == normalize_hostname(pattern)


def _match_wildcard(hostname: str, pattern: str) -> bool:
    """*.example.com matches api.example.com but NOT example.com itself."""
    p = normalize_hostname(pattern)
    if not p.startswith("*."):
        return False
    suffix = p[2:]  # strip "*."
    if not suffix:
        return False
    if hostname == suffix:
        return False
    return hostname.endswith("." + suffix)


def _match_cidr(hostname: str, pattern: str) -> bool:
    """Match IP against CIDR range. Non-IP hostnames → False."""
    try:
        net = ipaddress.ip_network(pattern, strict=False)
        ip = ipaddress.ip_address(hostname)
        return ip in net
    except (ValueError, ipaddress.AddressValueError):
        return False


def _match_regex(hostname: str, pattern: str) -> bool:
    """Regex match — invalid pattern → False (never crash)."""
    try:
        return bool(re.match(pattern, hostname))
    except (re.error, TypeError):
        return False


def matches(rule: ScopeRule, hostname: str) -> bool:
    """Check if rule matches hostname."""
    h = normalize_hostname(hostname)
    if not h:
        return False
    rt = (rule.rule_type or "").lower()
    if rt == "exact":
        return _match_exact(h, rule.pattern)
    if rt == "wildcard":
        return _match_wildcard(h, rule.pattern)
    if rt == "cidr":
        return _match_cidr(h, rule.pattern)
    if rt == "regex":
        return _match_regex(h, rule.pattern)
    return False


class ScopeValidator:
    """Evaluates hostnames against scope rules. Default deny."""

    def __init__(self, rules: list[ScopeRule] | None = None):
        self.rules = sorted(
            rules or [],
            key=lambda r: (r.action != "deny", r.priority),
        )

    def is_in_scope(self, hostname: str) -> bool:
        """Return True if hostname is allowed by rules. Default deny."""
        h = normalize_hostname(hostname)
        if not h:
            return False

        # Pass 1: deny rules (any match → False)
        for rule in self.rules:
            if (rule.action or "").lower() == "deny" and matches(rule, h):
                return False

        # Pass 2: allow rules (any match → True)
        for rule in self.rules:
            if (rule.action or "").lower() == "allow" and matches(rule, h):
                return True

        # Default deny
        return False

    @classmethod
    def from_domain(cls, domain: str) -> "ScopeValidator":
        """Build validator with default rules: allow domain + subdomains."""
        d = normalize_hostname(domain)
        if not d:
            return cls([])
        return cls([
            ScopeRule("exact", d, "allow"),
            ScopeRule("wildcard", f"*.{d}", "allow"),
        ])


def validate_chain(urls: list[str], validator: ScopeValidator) -> tuple[bool, str]:
    """Validate every hop in redirect chain."""
    from urllib.parse import urlparse
    for i, url in enumerate(urls):
        try:
            host = urlparse(url).hostname or ""
        except Exception:
            return False, f"hop {i}: invalid URL"
        if not validator.is_in_scope(host):
            return False, f"hop {i}: out of scope ({host})"
    return True, "all hops in scope"

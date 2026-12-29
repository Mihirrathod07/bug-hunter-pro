"""Exclusion check — deny rules only (fast path)."""
from .scope_validator import ScopeRule, matches, normalize_hostname


class ExclusionChecker:
    """Check if hostname is explicitly excluded by deny rules."""

    def __init__(self, deny_rules: list[ScopeRule] | None = None):
        self.deny_rules = [
            r for r in (deny_rules or [])
            if (r.action or "").lower() == "deny"
        ]

    def is_excluded(self, hostname: str) -> bool:
        """True if hostname matches any deny rule."""
        h = normalize_hostname(hostname)
        if not h:
            return False
        return any(matches(rule, h) for rule in self.deny_rules)

    def first_matching_rule(self, hostname: str) -> ScopeRule | None:
        """Return first matching deny rule (for debugging)."""
        h = normalize_hostname(hostname)
        if not h:
            return None
        for rule in self.deny_rules:
            if matches(rule, h):
                return rule
        return None

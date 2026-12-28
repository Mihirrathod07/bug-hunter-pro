# Recon Scope Enforcement

Every network request passes through the central scope engine.

## Components
- `policies/scope_validator.py` — domain/wildcard/CIDR matching
- `policies/redirect_validator.py` — hop-by-hop redirect validation
- `policies/exclusion_checker.py` — deny rules
- `policies/authorization.py` — authorization gate
- `policies/target_resolver.py` — DNS + IP guard (blocks private/metadata)
- `policies/rate_limits.py` — rate limiting

## Rules
- Default deny
- Deny before allow
- Snapshot frozen per job
- Every decision recorded
- Passive ≠ active: passive never auto-authorizes active

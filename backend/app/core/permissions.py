"""Role-based access control for the existing platform user roles.

This module intentionally uses User.global_role; it does not add tables,
columns, or a second role model.
"""
from fastapi import Depends, HTTPException, Request, status

from app.core.security import get_current_user


_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Permissions are resource:action strings. Unknown roles fail closed.
_ROLE_PERMISSIONS = {
    "admin": frozenset({"*"}),
    "analyst": frozenset({
        "dashboard:read",
        "projects:read", "projects:write",
        "auth_profiles:read", "auth_profiles:write",
        "scans:read", "scans:write",
        "findings:read", "findings:write",
        "reports:read", "reports:write",
        "coverage:read",
        "bounty:read", "bounty:write",
        "recon:read", "recon:write",
        "scope:read", "scope:write",
    }),
    # A normal registered account can operate its workspace and run
    # authorized assessments, but cannot change authorization/scope policy
    # or administer bounty policy.
    "user": frozenset({
        "dashboard:read",
        "projects:read", "projects:write",
        "auth_profiles:read", "auth_profiles:write",
        "scans:read", "scans:write",
        "findings:read", "findings:write",
        "reports:read",
        "coverage:read",
        "bounty:read",
        "recon:read", "recon:write",
        "scope:read",
    }),
    "viewer": frozenset({
        "dashboard:read",
        "projects:read",
        "auth_profiles:read",
        "scans:read",
        "findings:read",
        "reports:read",
        "coverage:read",
        "bounty:read",
        "recon:read",
        "scope:read",
    }),
}

_RESOURCE_NAMES = frozenset({
    "dashboard", "projects", "auth_profiles", "scans", "findings",
    "reports", "coverage", "bounty", "recon", "scope",
})


def permission_for_method(method: str) -> str:
    """Map safe HTTP methods to read; all other methods require write."""
    return "read" if method.upper() in _SAFE_METHODS else "write"


def has_permission(role: str | None, permission: str) -> bool:
    """Return whether a role has a permission; unknown roles deny by default."""
    normalized_role = (role or "").strip().lower()
    granted = _ROLE_PERMISSIONS.get(normalized_role, frozenset())
    return "*" in granted or permission in granted


def require_permission(permission: str):
    """FastAPI dependency enforcing one explicit resource:action permission."""
    if ":" not in permission:
        raise ValueError("Permission must use resource:action format")
    resource, action = permission.split(":", 1)
    if resource not in _RESOURCE_NAMES or action not in {"read", "write"}:
        raise ValueError(f"Unknown permission: {permission}")

    def dependency(current_user=Depends(get_current_user)):
        role = getattr(current_user, "global_role", None)
        if not has_permission(role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions",
            )
        return current_user

    return dependency


def require_request_permission(resource: str):
    """Enforce read/write RBAC for a router based on the HTTP method."""
    if resource not in _RESOURCE_NAMES:
        raise ValueError(f"Unknown RBAC resource: {resource}")

    def dependency(
        request: Request,
        current_user=Depends(get_current_user),
    ):
        action = permission_for_method(request.method)
        permission = f"{resource}:{action}"
        role = getattr(current_user, "global_role", None)
        if not has_permission(role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions",
            )
        return current_user

    return dependency

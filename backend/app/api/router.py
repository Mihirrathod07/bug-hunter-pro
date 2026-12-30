from fastapi import APIRouter, Depends

from app.api.routes import (
    dashboard,
    projects,
    auth_profiles,
    web_vapt,
    api_vapt,
    network_vapt,
    findings,
    reports,
    coverage,
    bounty_ops,
)
from app.api.routes import recon_orchestrator, scope_rules, auth, users
from app.core.permissions import require_request_permission

api_router = APIRouter()

# Public authentication endpoints remain public. Every operational router
# requires a valid bearer token and an appropriate role permission.
api_router.include_router(
    dashboard.router,
    prefix="/dashboard",
    tags=["dashboard"],
    dependencies=[Depends(require_request_permission("dashboard"))],
)
api_router.include_router(
    projects.router,
    prefix="/projects",
    tags=["projects"],
    dependencies=[Depends(require_request_permission("projects"))],
)
api_router.include_router(
    auth_profiles.router,
    prefix="/projects",
    tags=["auth-profiles"],
    dependencies=[Depends(require_request_permission("auth_profiles"))],
)
api_router.include_router(
    web_vapt.router,
    prefix="/web-vapt",
    tags=["web-vapt"],
    dependencies=[Depends(require_request_permission("scans"))],
)
api_router.include_router(
    api_vapt.router,
    prefix="/api-vapt",
    tags=["api-vapt"],
    dependencies=[Depends(require_request_permission("scans"))],
)
api_router.include_router(
    network_vapt.router,
    prefix="/network-vapt",
    tags=["network-vapt"],
    dependencies=[Depends(require_request_permission("scans"))],
)
api_router.include_router(
    findings.router,
    prefix="/findings",
    tags=["findings"],
    dependencies=[Depends(require_request_permission("findings"))],
)
api_router.include_router(
    reports.router,
    prefix="/reports",
    tags=["reports"],
    dependencies=[Depends(require_request_permission("reports"))],
)
api_router.include_router(
    coverage.router,
    prefix="/coverage",
    tags=["coverage"],
    dependencies=[Depends(require_request_permission("coverage"))],
)
api_router.include_router(
    bounty_ops.router,
    prefix="/bounty",
    tags=["bounty-ops"],
    dependencies=[Depends(require_request_permission("bounty"))],
)
api_router.include_router(
    recon_orchestrator.router,
    dependencies=[Depends(require_request_permission("recon"))],
)
api_router.include_router(
    scope_rules.router,
    dependencies=[Depends(require_request_permission("scope"))],
)

# Registration and login are intentionally unauthenticated.
api_router.include_router(auth.router, prefix="/auth", tags=["auth"])
# /users/me already depends on get_current_user in its route definition.
api_router.include_router(users.router, prefix="/users", tags=["users"])

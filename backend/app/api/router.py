from fastapi import APIRouter
from app.api.routes import dashboard, projects, auth_profiles, web_vapt, api_vapt, network_vapt, findings, reports, coverage, bounty_ops
from app.api.routes import recon_orchestrator, scope_rules

api_router = APIRouter()
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["dashboard"])
api_router.include_router(projects.router, prefix="/projects", tags=["projects"])
api_router.include_router(auth_profiles.router, prefix="/projects", tags=["auth-profiles"])
api_router.include_router(web_vapt.router, prefix="/web-vapt", tags=["web-vapt"])
api_router.include_router(api_vapt.router, prefix="/api-vapt", tags=["api-vapt"])
api_router.include_router(network_vapt.router, prefix="/network-vapt", tags=["network-vapt"])
api_router.include_router(findings.router, prefix="/findings", tags=["findings"])
api_router.include_router(reports.router, prefix="/reports", tags=["reports"])
api_router.include_router(coverage.router, prefix="/coverage", tags=["coverage"])
api_router.include_router(bounty_ops.router, prefix="/bounty", tags=["bounty-ops"])
api_router.include_router(recon_orchestrator.router)
api_router.include_router(scope_rules.router)
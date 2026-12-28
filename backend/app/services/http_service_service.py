"""HTTP service persistence.

Persists items from http_probe module into recon_http_services.
Also logs tool execution in recon_tool_executions.
"""
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.http_service import ReconHttpService
from app.models.tool_execution import ReconToolExecution


class HttpServiceService:
    def __init__(self, db: Session):
        self.db = db

    def persist_results(
        self,
        project_id: str,
        module_result: dict[str, Any],
        *,
        scan_job_id: str | None = None,
    ) -> dict[str, int]:
        """Upsert HTTP service rows. Dedupe on (project_id, url, status_code)."""
        items = module_result.get("items", [])
        inserted = 0
        updated = 0
        skipped = 0
        new_items: list[dict[str, Any]] = []
        changed_items: list[dict[str, Any]] = []

        for item in items:
            url = (item.get("url") or "").strip()
            if not url:
                skipped += 1
                continue

            status = item.get("status_code")
            existing = (
                self.db.query(ReconHttpService)
                .filter_by(project_id=project_id, url=url, status_code=status)
                .first()
            )

            if existing:
                before = (existing.status_code, existing.title or "", existing.final_url or "")
                existing.final_url = item.get("final_url", existing.final_url)
                existing.title = item.get("title", existing.title)
                existing.server = item.get("server", existing.server)
                existing.tech_json = item.get("tech", existing.tech_json)
                existing.headers_json = item.get("headers", existing.headers_json)
                existing.tls_json = item.get("tls", existing.tls_json)
                existing.probed_at = datetime.utcnow()
                updated += 1
                after = (existing.status_code, existing.title or "", existing.final_url or "")
                if before != after:
                    changed_items.append({"url": url, "status_code": existing.status_code, "title": existing.title or ""})
            else:
                self.db.add(ReconHttpService(
                    id=str(uuid4()),
                    project_id=project_id,
                    url=url,
                    final_url=item.get("final_url", ""),
                    host=item.get("host", ""),
                    scheme=item.get("scheme", ""),
                    port=item.get("port", ""),
                    status_code=status,
                    title=item.get("title", ""),
                    content_type=item.get("content_type", ""),
                    content_length=item.get("content_length"),
                    server=item.get("server", ""),
                    headers_json=item.get("headers", {}),
                    tech_json=item.get("tech", []),
                    tls_json=item.get("tls", {}),
                    source=item.get("source", "httpx"),
                    in_scope=(item.get("scope_decision") == "allowed"),
                    raw_json=item,
                ))
                inserted += 1
                new_items.append({"url": url, "status_code": status, "title": item.get("title", "")})

        self.db.commit()
        return {"inserted": inserted, "updated": updated, "skipped": skipped, "new_items": new_items, "changed_items": changed_items}

    def log_tool_execution(
        self,
        project_id: str | None,
        module: str,
        module_result: dict[str, Any],
        target: str,
        *,
        scan_job_id: str | None = None,
    ) -> str:
        exec_id = str(uuid4())
        self.db.add(ReconToolExecution(
            id=exec_id,
            project_id=project_id,
            scan_job_id=scan_job_id,
            module=module,
            tool_name=module_result.get("adapter_tool", "httpx"),
            tool_version=module_result.get("adapter_version", ""),
            target=target[:500] if target else "",
            success=(len(module_result.get("errors", [])) == 0),
            duration_ms=module_result.get("duration_ms"),
            result_count=len(module_result.get("items", [])),
            error="; ".join(module_result.get("errors", [])) or None,
            finished_at=datetime.utcnow(),
        ))
        self.db.commit()
        return exec_id

    def list_by_project(
        self,
        project_id: str,
        *,
        in_scope_only: bool = False,
        status_min: int | None = None,
        status_max: int | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        q = self.db.query(ReconHttpService).filter_by(project_id=project_id)
        if in_scope_only:
            q = q.filter_by(in_scope=True)
        if status_min is not None:
            q = q.filter(ReconHttpService.status_code >= status_min)
        if status_max is not None:
            q = q.filter(ReconHttpService.status_code <= status_max)
        q = q.order_by(ReconHttpService.probed_at.desc()).limit(limit)
        return [
            {
                "id": s.id,
                "url": s.url,
                "final_url": s.final_url,
                "host": s.host,
                "status_code": s.status_code,
                "title": s.title,
                "server": s.server,
                "tech": s.tech_json,
                "in_scope": s.in_scope,
                "probed_at": s.probed_at.isoformat() if s.probed_at else None,
            }
            for s in q
        ]
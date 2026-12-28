"""URL/endpoint persistence + queries."""
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.endpoint import ReconEndpoint
from app.models.tool_execution import ReconToolExecution


class ReconEndpointService:
    def __init__(self, db: Session):
        self.db = db

    def persist_results(
        self,
        project_id: str,
        module_result: dict[str, Any],
        *,
        scan_job_id: str | None = None,
    ) -> dict[str, int]:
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
            url = url[:2048]  # truncate to fit column

            existing = (
                self.db.query(ReconEndpoint)
                .filter_by(project_id=project_id, url=url)
                .first()
            )

            sources = item.get("sources", [])

            if existing:
                merged_sources = set(existing.sources or [])
                merged_sources.update(sources)
                merged = sorted(merged_sources)
                changed = set(merged) != set(existing.sources or [])
                existing.sources = merged
                existing.last_seen = datetime.utcnow()
                existing.method = item.get("method", existing.method)
                existing.query_params = item.get("query_params", existing.query_params)
                updated += 1
                if changed:
                    changed_items.append({"url": url, "sources": merged})
            else:
                self.db.add(ReconEndpoint(
                    id=str(uuid4()),
                    project_id=project_id,
                    url=url,
                    hostname=item.get("hostname", ""),
                    path=item.get("path", "/"),
                    method=item.get("method", "GET"),
                    query_params=item.get("query_params", []),
                    sources=sources,
                    in_scope=(item.get("scope_decision") == "allowed"),
                    raw_json=item,
                ))
                inserted += 1
                new_items.append({"url": url, "hostname": item.get("hostname", "")})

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
            tool_name=",".join(module_result.get("sources_used", [])) or "unknown",
            tool_version="",
            target=target,
            success=(len(module_result.get("errors", [])) == 0),
            result_count=module_result.get("total", 0),
            error="; ".join(module_result.get("errors", [])) or None,
            finished_at=datetime.utcnow(),
        ))
        self.db.commit()
        return exec_id

    def list_by_project(
        self,
        project_id: str,
        *,
        hostname: str | None = None,
        in_scope_only: bool = True,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        q = self.db.query(ReconEndpoint).filter_by(project_id=project_id)
        if hostname:
            q = q.filter_by(hostname=hostname)
        if in_scope_only:
            q = q.filter_by(in_scope=True)
        q = q.order_by(ReconEndpoint.last_seen.desc()).limit(limit)
        return [
            {
                "id": e.id,
                "url": e.url,
                "hostname": e.hostname,
                "path": e.path,
                "method": e.method,
                "query_params": e.query_params,
                "sources": e.sources,
                "in_scope": e.in_scope,
                "first_seen": e.first_seen.isoformat() if e.first_seen else None,
                "last_seen": e.last_seen.isoformat() if e.last_seen else None,
            }
            for e in q
        ]

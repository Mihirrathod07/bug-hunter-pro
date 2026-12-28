"""Subdomain persistence + queries."""
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.recon_subdomain import ReconSubdomain
from app.models.tool_execution import ReconToolExecution


class ReconSubdomainService:
    def __init__(self, db: Session):
        self.db = db

    def persist_results(
        self,
        project_id: str,
        module_result: dict[str, Any],
        *,
        scan_job_id: str | None = None,
    ) -> dict[str, Any]:
        items = module_result.get("items", [])
        inserted = 0
        updated = 0
        new_subdomains: list[str] = []
        new_items: list[dict[str, Any]] = []
        changed_items: list[dict[str, Any]] = []

        for item in items:
            sub = (item.get("hostname") or "").strip().lower()
            if not sub:
                continue

            existing = (
                self.db.query(ReconSubdomain)
                .filter_by(project_id=project_id, subdomain=sub)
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
                existing.is_wildcard = item.get("is_wildcard", existing.is_wildcard)
                existing.confidence = item.get("confidence", existing.confidence)
                existing.raw_json = item.get("raw", existing.raw_json)
                updated += 1
                if changed:
                    changed_items.append({"subdomain": sub, "sources": merged})
            else:
                self.db.add(ReconSubdomain(
                    id=str(uuid4()),
                    project_id=project_id,
                    domain=item.get("domain", ""),
                    subdomain=sub,
                    sources=sources,
                    confidence=item.get("confidence", 0.5),
                    in_scope=item.get("scope_decision") == "allowed",
                    resolved=None,
                    ips=[],
                    is_wildcard=item.get("is_wildcard", False),
                    raw_json=item.get("raw", {}),
                ))
                inserted += 1
                new_subdomains.append(sub)
                new_items.append({"subdomain": sub, "domain": item.get("domain", ""), "sources": sources})

        self.db.commit()
        return {
            "inserted": inserted,
            "updated": updated,
            "new_subdomains": new_subdomains,
            "new_items": new_items,
            "changed_items": changed_items,
        }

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
            duration_ms=None,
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
        in_scope_only: bool = True,
        exclude_wildcards: bool = True,
        min_confidence: float | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        q = self.db.query(ReconSubdomain).filter_by(project_id=project_id)
        if in_scope_only:
            q = q.filter_by(in_scope=True)
        if exclude_wildcards:
            q = q.filter_by(is_wildcard=False)
        if min_confidence is not None:
            q = q.filter(ReconSubdomain.confidence >= min_confidence)
        q = q.order_by(
            ReconSubdomain.confidence.desc(),
            ReconSubdomain.subdomain.asc(),
        ).limit(limit)
        return [
            {
                "id": s.id,
                "subdomain": s.subdomain,
                "domain": s.domain,
                "sources": s.sources,
                "confidence": s.confidence,
                "in_scope": s.in_scope,
                "resolved": s.resolved,
                "ips": s.ips,
                "is_wildcard": s.is_wildcard,
                "first_seen": s.first_seen.isoformat() if s.first_seen else None,
                "last_seen": s.last_seen.isoformat() if s.last_seen else None,
            }
            for s in q
        ]

    def count_by_source(self, project_id: str) -> dict[str, int]:
        rows = (
            self.db.query(ReconSubdomain)
            .filter_by(project_id=project_id)
            .all()
        )
        counts: dict[str, int] = {}
        for row in rows:
            for src in (row.sources or []):
                counts[src] = counts.get(src, 0) + 1
        return counts

    def detect_new(
        self,
        project_id: str,
        since: datetime,
    ) -> list[str]:
        rows = (
            self.db.query(ReconSubdomain)
            .filter(
                ReconSubdomain.project_id == project_id,
                ReconSubdomain.first_seen > since,
            )
            .all()
        )
        return [r.subdomain for r in rows]
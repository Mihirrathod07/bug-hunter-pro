"""Certificate intelligence service — persistence layer.

Persists certificate items from the certificate module into
recon_certificates table, deduplicating by (project_id, hostname, fingerprint).
Also logs the tool execution in recon_tool_executions.
"""
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.certificate import ReconCertificate
from app.models.tool_execution import ReconToolExecution


class CertificateService:
    """Persist + query certificates."""

    def __init__(self, db: Session):
        self.db = db

    def persist_results(
        self,
        project_id: str,
        module_result: dict[str, Any],
        *,
        scan_job_id: str | None = None,
    ) -> dict[str, int]:
        """Persist a certificate module result. Returns counts.

        Dedupes on (project_id, hostname, fingerprint_sha256) —
        existing rows are updated (last-seen), not duplicated.
        """
        items = module_result.get("items", [])
        inserted = 0
        updated = 0
        skipped = 0

        for item in items:
            hostname = item.get("hostname", "").strip().lower()
            if not hostname:
                skipped += 1
                continue

            fp = item.get("fingerprint_sha256", "")
            in_scope = item.get("scope_decision") == "allowed"

            existing = (
                self.db.query(ReconCertificate)
                .filter_by(
                    project_id=project_id,
                    hostname=hostname,
                    fingerprint_sha256=fp,
                )
                .first()
            )

            if existing:
                existing.discovered_at = datetime.utcnow()
                existing.in_scope = in_scope
                existing.raw_json = item
                updated += 1
            else:
                self.db.add(ReconCertificate(
                    id=str(uuid4()),
                    project_id=project_id,
                    hostname=hostname,
                    fingerprint_sha256=fp,
                    subject=item.get("subject", ""),
                    issuer=item.get("issuer", ""),
                    valid_from=_parse_dt(item.get("not_before")),
                    valid_to=_parse_dt(item.get("not_after")),
                    source=item.get("source", "crtsh"),
                    in_scope=in_scope,
                    raw_json=item,
                ))
                inserted += 1

        self.db.commit()
        return {
            "inserted": inserted,
            "updated": updated,
            "skipped": skipped,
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
        """Record the adapter run in recon_tool_executions. Returns execution id."""
        exec_id = str(uuid4())
        self.db.add(ReconToolExecution(
            id=exec_id,
            project_id=project_id,
            scan_job_id=scan_job_id,
            module=module,
            tool_name=module_result.get("adapter_tool", "unknown"),
            tool_version=module_result.get("adapter_version", ""),
            target=target,
            success=(len(module_result.get("errors", [])) == 0),
            duration_ms=module_result.get("duration_ms"),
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
        in_scope_only: bool = False,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Query certificates for a project. Returns plain dicts."""
        q = self.db.query(ReconCertificate).filter_by(project_id=project_id)
        if in_scope_only:
            q = q.filter_by(in_scope=True)
        q = q.order_by(ReconCertificate.discovered_at.desc()).limit(limit)
        return [
            {
                "id": c.id,
                "hostname": c.hostname,
                "issuer": c.issuer,
                "subject": c.subject,
                "fingerprint_sha256": c.fingerprint_sha256,
                "valid_from": c.valid_from.isoformat() if c.valid_from else None,
                "valid_to": c.valid_to.isoformat() if c.valid_to else None,
                "source": c.source,
                "in_scope": c.in_scope,
                "discovered_at": c.discovered_at.isoformat() if c.discovered_at else None,
            }
            for c in q
        ]


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00").split("+")[0])
    except Exception:
        return None
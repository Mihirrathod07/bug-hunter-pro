"""DNS record persistence + queries.

Persists DNS records. Also updates recon_subdomains.resolved + .ips.
"""
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.recon_dns import ReconDnsRecord
from app.models.recon_subdomain import ReconSubdomain
from app.models.tool_execution import ReconToolExecution


class ReconDnsService:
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
        linked = 0

        for item in items:
            hostname = (item.get("hostname") or "").strip().lower()
            if not hostname:
                continue

            records = item.get("records", {})
            in_scope = item.get("scope_decision") == "allowed"

            for rtype, values in records.items():
                if not values:
                    continue
                for value in values:
                    value = str(value).strip()
                    if not value:
                        continue

                    existing = (
                        self.db.query(ReconDnsRecord)
                        .filter_by(
                            project_id=project_id,
                            hostname=hostname,
                            record_type=rtype,
                            value=value,
                        )
                        .first()
                    )

                    if existing:
                        existing.last_seen = datetime.utcnow()
                        existing.in_scope = in_scope
                        updated += 1
                    else:
                        self.db.add(ReconDnsRecord(
                            id=str(uuid4()),
                            project_id=project_id,
                            hostname=hostname,
                            record_type=rtype,
                            value=value[:2000],
                            resolver=item.get("resolver", ""),
                            source=item.get("source", "dnspython"),
                            in_scope=in_scope,
                        ))
                        inserted += 1

            sub = (
                self.db.query(ReconSubdomain)
                .filter_by(project_id=project_id, subdomain=hostname)
                .first()
            )
            if sub:
                sub.resolved = bool(item.get("resolved"))
                sub.ips = item.get("ips", [])
                sub.last_seen = datetime.utcnow()
                linked += 1

        self.db.commit()
        return {
            "inserted": inserted,
            "updated": updated,
            "subdomains_linked": linked,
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
            tool_name="dnspython",
            tool_version="",
            target=target,
            success=(len(module_result.get("errors", [])) == 0),
            result_count=module_result.get("resolved", 0),
            error="; ".join(module_result.get("errors", [])) or None,
            finished_at=datetime.utcnow(),
        ))
        self.db.commit()
        return exec_id

    def list_records(
        self,
        project_id: str,
        *,
        hostname: str | None = None,
        record_type: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        q = self.db.query(ReconDnsRecord).filter_by(project_id=project_id)
        if hostname:
            q = q.filter_by(hostname=hostname)
        if record_type:
            q = q.filter_by(record_type=record_type)
        q = q.order_by(ReconDnsRecord.last_seen.desc()).limit(limit)
        return [
            {
                "id": r.id,
                "hostname": r.hostname,
                "record_type": r.record_type,
                "value": r.value,
                "resolver": r.resolver,
                "in_scope": r.in_scope,
                "first_seen": r.first_seen.isoformat() if r.first_seen else None,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None,
            }
            for r in q
        ]

    def detect_ip_changes(
        self,
        project_id: str,
        hostname: str,
    ) -> dict[str, Any]:
        records = (
            self.db.query(ReconDnsRecord)
            .filter_by(project_id=project_id, hostname=hostname)
            .filter(ReconDnsRecord.record_type.in_(["A", "AAAA"]))
            .order_by(ReconDnsRecord.first_seen.asc())
            .all()
        )
        if not records:
            return {"current_ips": [], "historical_ips": [], "changed": False}

        latest = max(r.last_seen for r in records)
        current = sorted({r.value for r in records if r.last_seen == latest})
        historical = sorted({r.value for r in records})

        return {
            "current_ips": current,
            "historical_ips": historical,
            "changed": len(historical) > len(current),
        }

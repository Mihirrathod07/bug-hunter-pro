"""Persist recon diff/change events (new assets/changes since last seen)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.recon_change import ReconChange


class ReconChangeService:
    def __init__(self, db: Session):
        self.db = db

    def record_changes(self, project_id: str, domain: str, items: list[dict[str, Any]]) -> int:
        created = 0
        for it in items:
            key = str(it.get("entity_key") or "")[:700]
            etype = str(it.get("entity_type") or "")[:50]
            ctype = str(it.get("change_type") or "new")[:50]
            if not key or not etype:
                continue
            # de-dupe: avoid spamming same unseen new/change event for same key
            exists = (
                self.db.query(ReconChange)
                .filter_by(project_id=str(project_id), entity_type=etype, entity_key=key, change_type=ctype, seen=False)
                .first()
            )
            if exists:
                exists.title = str(it.get("title") or exists.title)[:500]
                exists.detail_json = it.get("detail_json") or exists.detail_json or {}
                exists.domain = (domain or exists.domain or "")[:255]
                exists.created_at = datetime.utcnow()
                continue
            self.db.add(ReconChange(
                project_id=str(project_id),
                domain=(domain or "")[:255],
                entity_type=etype,
                entity_key=key,
                change_type=ctype,
                title=str(it.get("title") or "")[:500],
                detail_json=it.get("detail_json") or {},
                seen=False,
            ))
            created += 1
        if created or items:
            self.db.commit()
        return created

    def list_changes(self, project_id: str, *, unseen_only: bool = False, limit: int = 200) -> list[dict[str, Any]]:
        q = self.db.query(ReconChange).filter(ReconChange.project_id == str(project_id))
        if unseen_only:
            q = q.filter(ReconChange.seen == False)  # noqa: E712
        rows = q.order_by(ReconChange.created_at.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "project_id": r.project_id,
                "domain": r.domain,
                "entity_type": r.entity_type,
                "entity_key": r.entity_key,
                "change_type": r.change_type,
                "title": r.title,
                "detail_json": r.detail_json or {},
                "seen": bool(r.seen),
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]

    def mark_seen(self, project_id: str, *, change_ids: list[str] | None = None, mark_all: bool = False) -> int:
        q = self.db.query(ReconChange).filter(ReconChange.project_id == str(project_id), ReconChange.seen == False)  # noqa: E712
        if not mark_all:
            ids = [str(x) for x in (change_ids or []) if str(x).strip()]
            if not ids:
                return 0
            q = q.filter(ReconChange.id.in_(ids))
        rows = q.all()
        now = datetime.utcnow()
        for r in rows:
            r.seen = True
            # keep timestamp by not adding field; created_at remains event time
        self.db.commit()
        return len(rows)

    def summary(self, project_id: str) -> dict[str, Any]:
        q = self.db.query(ReconChange).filter(ReconChange.project_id == str(project_id))
        rows = q.order_by(ReconChange.created_at.desc()).limit(500).all()
        unseen = [r for r in rows if not r.seen]
        by_type: dict[str, int] = {}
        for r in unseen:
            by_type[r.entity_type] = by_type.get(r.entity_type, 0) + 1
        latest = rows[0].created_at.isoformat() if rows and rows[0].created_at else None
        return {"project_id": str(project_id), "unseen_count": len(unseen), "by_type": by_type, "latest_at": latest}

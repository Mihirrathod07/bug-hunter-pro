"""Recon change events for diff/notify (new asset/change since last seen)."""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, Boolean, JSON, Index, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconChange(Base):
    __tablename__ = "recon_changes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    entity_type: Mapped[str] = mapped_column(String(50), index=True)  # subdomain/http_service/endpoint/dns_record/certificate
    entity_key: Mapped[str] = mapped_column(String(700), default="", index=True)
    change_type: Mapped[str] = mapped_column(String(50), index=True)  # new/changed
    title: Mapped[str] = mapped_column(String(500), default="")
    detail_json: Mapped[dict] = mapped_column(JSON, default=dict)
    seen: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)

    __table_args__ = (
        Index("ix_recon_change_project_seen", "project_id", "seen", "created_at"),
    )

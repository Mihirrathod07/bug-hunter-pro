"""Recon subdomain inventory — table: recon_subdomains."""
import uuid
from datetime import datetime
from sqlalchemy import (
    String, DateTime, ForeignKey, JSON, Boolean, Float, Index,
)
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconSubdomain(Base):
    __tablename__ = "recon_subdomains"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"),
        index=True, nullable=False,
    )
    domain: Mapped[str] = mapped_column(
        String(255), index=True, nullable=False,
    )
    subdomain: Mapped[str] = mapped_column(
        String(500), index=True, nullable=False,
    )
    sources: Mapped[list] = mapped_column(JSON, default=list)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, index=True)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    resolved: Mapped[bool | None] = mapped_column(Boolean, nullable=True, index=True)
    ips: Mapped[list] = mapped_column(JSON, default=list)
    is_wildcard: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    raw_json: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True,
    )

    __table_args__ = (
        Index("ix_subdomain_project_sub", "project_id", "subdomain", unique=True),
    )
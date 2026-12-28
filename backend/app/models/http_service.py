"""HTTP service inventory — table: recon_http_services.

Stores one row per probed URL. Unique on (project_id, url, status_code).
"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, JSON, Integer, Float, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconHttpService(Base):
    __tablename__ = "recon_http_services"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"),
        index=True, nullable=False,
    )
    url: Mapped[str] = mapped_column(String(2000), nullable=False, index=True)
    final_url: Mapped[str] = mapped_column(String(2000), default="")
    host: Mapped[str] = mapped_column(String(255), index=True, default="")
    scheme: Mapped[str] = mapped_column(String(8), default="")
    port: Mapped[str] = mapped_column(String(8), default="")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str] = mapped_column(String(500), default="")
    content_type: Mapped[str] = mapped_column(String(200), default="")
    content_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    server: Mapped[str] = mapped_column(String(200), default="")
    headers_json: Mapped[dict] = mapped_column(JSON, default=dict)
    tech_json: Mapped[list] = mapped_column(JSON, default=list)
    tls_json: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[str] = mapped_column(String(64), default="httpx")
    in_scope: Mapped[bool] = mapped_column(default=False, index=True)
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    raw_json: Mapped[dict] = mapped_column(JSON, default=dict)
    probed_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )

    __table_args__ = (
        Index("ix_http_project_url_status",
              "project_id", "url", "status_code",
              unique=True),
    )
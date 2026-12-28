"""URL/endpoint discovery — table: recon_endpoints.

One row per unique URL per project. Tracks sources + query params.
"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, JSON, Boolean, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconEndpoint(Base):
    __tablename__ = "recon_endpoints"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"),
        index=True, nullable=False,
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True, default="")
    path: Mapped[str] = mapped_column(String(1000), default="/")
    method: Mapped[str] = mapped_column(String(16), default="GET")
    query_params: Mapped[list] = mapped_column(JSON, default=list)
    sources: Mapped[list] = mapped_column(JSON, default=list)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    raw_json: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True,
    )

    __table_args__ = (
        Index("ix_endpoint_project_url", "project_id", "url", unique=True),
    )

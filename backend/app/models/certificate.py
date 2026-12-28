"""Certificate intelligence — table: recon_certificates.

Stores TLS certificates discovered via CT logs / crtsh / etc.
"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, JSON, Text, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconCertificate(Base):
    __tablename__ = "recon_certificates"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"),
        index=True, nullable=False,
    )
    hostname: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(128), index=True)
    subject: Mapped[str] = mapped_column(String(500), default="")
    issuer: Mapped[str] = mapped_column(String(500), default="")
    san_json: Mapped[list] = mapped_column(JSON, default=list)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="")
    in_scope: Mapped[bool] = mapped_column(default=False, index=True)
    raw_json: Mapped[dict] = mapped_column(JSON, default=dict)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )

    __table_args__ = (
        Index("ix_cert_project_hostname_fp",
              "project_id", "hostname", "fingerprint_sha256",
              unique=True),
    )
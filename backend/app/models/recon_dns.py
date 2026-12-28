"""DNS intelligence — table: recon_dns_records.

One row per (project, hostname, record_type, value).
"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, Integer, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconDnsRecord(Base):
    __tablename__ = "recon_dns_records"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"),
        index=True, nullable=False,
    )
    hostname: Mapped[str] = mapped_column(
        String(500), index=True, nullable=False,
    )
    record_type: Mapped[str] = mapped_column(
        String(16), index=True, nullable=False,
    )
    value: Mapped[str] = mapped_column(String(2000), nullable=False)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolver: Mapped[str] = mapped_column(String(128), default="")
    source: Mapped[str] = mapped_column(String(64), default="dnspython")
    in_scope: Mapped[bool] = mapped_column(default=False, index=True)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True,
    )

    __table_args__ = (
        Index("ix_dns_project_host_type_value",
              "project_id", "hostname", "record_type", "value",
              unique=True),
        Index("ix_dns_hostname_type", "hostname", "record_type"),
    )

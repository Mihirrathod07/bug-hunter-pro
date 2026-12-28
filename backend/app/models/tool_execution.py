"""Tool execution audit log — table: recon_tool_executions.

Every adapter invocation is recorded here.
"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, JSON, Integer, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ReconToolExecution(Base):
    __tablename__ = "recon_tool_executions"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="SET NULL"),
        index=True, nullable=True,
    )
    scan_job_id: Mapped[str | None] = mapped_column(
        String(36), index=True, nullable=True,
    )
    module: Mapped[str] = mapped_column(String(64), index=True, default="")
    tool_name: Mapped[str] = mapped_column(String(64), index=True)
    tool_version: Mapped[str] = mapped_column(String(64), default="")
    target: Mapped[str] = mapped_column(String(500), default="")
    command: Mapped[list] = mapped_column(JSON, default=list)
    success: Mapped[bool] = mapped_column(default=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    stdout_preview: Mapped[str] = mapped_column(Text, default="")
    stderr_preview: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
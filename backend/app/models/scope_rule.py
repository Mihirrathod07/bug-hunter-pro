"""ScopeRule ORM — per-project scope rules (allow/deny).

Table: scope_rules
  id          UUID
  project_id  FK → projects.id
  rule_type   exact|wildcard|cidr|regex
  pattern     the pattern string
  action      allow|deny
  priority    int (lower = higher priority within allow/deny group)
  notes       free text

Evaluation: deny first, then allow, default deny.
"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey, Integer, Text, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class ScopeRule(Base):
    __tablename__ = "scope_rules"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"),
        index=True, nullable=False,
    )
    rule_type: Mapped[str] = mapped_column(String(16), nullable=False)
    pattern: Mapped[str] = mapped_column(String(500), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False, default="allow")
    priority: Mapped[int] = mapped_column(Integer, default=100)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index("ix_scope_rules_project_action", "project_id", "action"),
    )

"""Pydantic schemas for scope rules API."""
from datetime import datetime
from typing import Optional, Literal
from pydantic import BaseModel, Field

RuleType = Literal["exact", "wildcard", "cidr", "regex"]
Action = Literal["allow", "deny"]


class ScopeRuleCreate(BaseModel):
    rule_type: RuleType = Field(..., description="exact|wildcard|cidr|regex")
    pattern: str = Field(..., min_length=1, max_length=500)
    action: Action = Field(..., description="allow|deny")
    priority: int = Field(100, ge=1, le=1000)
    notes: str = Field("", max_length=500)
    authorization_confirmed: bool = Field(
        False,
        description="Self-declared confirmation of authorization for scope changes",
    )
    policy_snapshot_id: Optional[int] = Field(
        None, description="Optional project-bound policy snapshot to anchor rules"
    )


class ScopeRuleOut(BaseModel):
    id: str
    project_id: str
    rule_type: str
    pattern: str
    action: str
    priority: int
    notes: str = ""
    created_at: Optional[datetime] = None


class ScopeSeedRequest(BaseModel):
    domain: str = Field(..., description="Root domain for default allow rules")
    authorization_confirmed: bool = Field(
        False,
        description="Self-declared confirmation of authorization for scope changes",
    )
    policy_snapshot_id: Optional[int] = Field(
        None, description="Optional project-bound policy snapshot to anchor rules"
    )

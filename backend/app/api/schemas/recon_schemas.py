"""Pydantic schemas for recon API."""
from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


class SubdomainOut(BaseModel):
    id: str
    subdomain: str
    domain: str
    sources: list[str] = []
    confidence: float = 0.5
    in_scope: bool = False
    resolved: Optional[bool] = None
    ips: list[str] = []
    is_wildcard: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class DnsRecordOut(BaseModel):
    id: str
    hostname: str
    record_type: str
    value: str
    resolver: str = ""
    in_scope: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class HttpServiceOut(BaseModel):
    id: str
    url: str
    final_url: str = ""
    host: str = ""
    status_code: Optional[int] = None
    title: str = ""
    server: str = ""
    tech: list[str] = []
    in_scope: bool = False
    probed_at: Optional[datetime] = None


class CertificateOut(BaseModel):
    id: str
    hostname: str
    issuer: str = ""
    subject: str = ""
    fingerprint_sha256: str = ""
    valid_from: Optional[datetime] = None
    valid_to: Optional[datetime] = None
    source: str = ""
    in_scope: bool = False
    discovered_at: Optional[datetime] = None


class EndpointOut(BaseModel):
    id: str
    url: str
    hostname: str = ""
    path: str = "/"
    method: str = "GET"
    query_params: list[str] = []
    sources: list[str] = []
    in_scope: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class ToolExecutionOut(BaseModel):
    id: str
    module: str
    tool_name: str
    success: bool
    result_count: int = 0
    duration_ms: Optional[int] = None
    error: Optional[str] = None
    finished_at: Optional[datetime] = None


class ReconRunRequest(BaseModel):
    domain: str = Field(..., description="Root domain to run recon on (must be in-scope for the project)")
    stages: list[str] = Field(
        default_factory=lambda: ["subdomain", "certificate", "dns", "http", "url"],
        description="Which stages to run",
    )
    config: dict[str, Any] = Field(default_factory=dict)
    authorization_confirmed: bool = False
    policy_snapshot_id: int | None = None
    custom_header_name: str = ""
    custom_header_value: str = ""
    max_rps: float = Field(default=5.0, ge=0.1, le=30.0, description="Max HTTP requests/sec for active probing/crawling")
    max_hosts: int = Field(default=200, ge=1, le=2000, description="Cap number of hosts probed/crawled per run")


class ReconRunResponse(BaseModel):
    project_id: str
    domain: str
    stages: dict[str, Any]
    totals: dict[str, int]
    errors: list[str]
    duration_ms: int
    started_at: str
    finished_at: str
    status: str = "completed"
    safety: dict[str, Any] = Field(default_factory=dict)

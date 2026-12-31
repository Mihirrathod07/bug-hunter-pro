from pydantic import BaseModel, Field
from typing import Optional, List, Any, Dict
from datetime import datetime


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    client_name: str = ""
    description: str = ""


class ProjectOut(ProjectCreate):
    id: int
    created_at: datetime
    class Config:
        from_attributes = True


class TargetCreate(BaseModel):
    name: str = ""
    base_url: str = Field(min_length=4, max_length=500)
    scope_notes: str = ""
    allow_out_of_scope: bool = False


class TargetUpdate(BaseModel):
    name: Optional[str] = None
    scope_notes: Optional[str] = None
    allow_out_of_scope: Optional[bool] = None


class TargetOut(TargetCreate):
    id: int
    project_id: int
    created_at: datetime
    class Config:
        from_attributes = True


class ScanCreate(BaseModel):
    target_id: int
    scan_type: str = "web"  # web/api/network
    profile: str = "safe"
    authorization_confirmed: bool = False
    config: Dict[str, Any] = Field(default_factory=dict)


class AuthProfileCreate(BaseModel):
    name: str = ""
    role: str = "user"
    mode: str = "manual"  # manual | form_login
    login_url: str = ""
    username_field: str = ""
    password_field: str = ""
    username: str = ""
    password: str = ""
    csrf_field: str = ""
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    bearer_token: str = ""
    notes: str = ""


class AuthProfileUpdate(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    mode: Optional[str] = None
    login_url: Optional[str] = None
    username_field: Optional[str] = None
    password_field: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    csrf_field: Optional[str] = None
    headers: Optional[Dict[str, str]] = None
    cookies: Optional[Dict[str, str]] = None
    bearer_token: Optional[str] = None
    notes: Optional[str] = None


class AuthProfileOut(BaseModel):
    id: int
    project_id: int
    name: str
    role: str
    mode: str
    login_url: str = ""
    username_field: str = ""
    password_field: str = ""
    username: str = ""
    csrf_field: str = ""
    has_password: bool = False
    has_bearer_token: bool = False
    header_names: List[str] = Field(default_factory=list)
    cookie_names: List[str] = Field(default_factory=list)
    notes: str = ""
    created_at: datetime
    updated_at: datetime


class AuthVerifyRequest(BaseModel):
    target_id: int


class FindingOut(BaseModel):
    id: int
    scan_id: int
    title: str
    category: str
    owasp_category: str = ""
    severity: str
    cvss: float
    status: str
    affected_url: str
    method: str = "GET"
    parameter: str
    payload: str
    evidence: str
    request_evidence: str = ""
    response_evidence: str = ""
    impact: str
    remediation: str
    reproduction: str = ""
    confidence: str
    validation_note: str = ""
    fingerprint: str = ""
    created_at: datetime
    class Config:
        from_attributes = True


class FindingUpdate(BaseModel):
    status: Optional[str] = None
    validation_note: Optional[str] = None


class PolicySnapshotCreate(BaseModel):
    project_id: int
    name: str = ""
    version: Optional[int] = None
    program_url: str = ""
    allowed_hosts: List[str] = Field(default_factory=list)
    in_scope_paths: List[str] = Field(default_factory=list)
    out_of_scope_paths: List[str] = Field(default_factory=list)
    automated_scanning_allowed: bool = True
    max_requests_per_minute: int = 0
    rules_of_engagement: str = ""
    evidence_requirements: str = ""
    notes: str = ""


class PolicySnapshotOut(BaseModel):
    id: int
    project_id: int
    name: str
    version: int
    program_url: str = ""
    allowed_hosts: List[str] = Field(default_factory=list)
    in_scope_paths: List[str] = Field(default_factory=list)
    out_of_scope_paths: List[str] = Field(default_factory=list)
    automated_scanning_allowed: bool = True
    max_requests_per_minute: int = 0
    rules_of_engagement: str = ""
    evidence_requirements: str = ""
    notes: str = ""
    created_at: datetime
    class Config:
        from_attributes = True


class PolicyCheckRequest(BaseModel):
    url: str


class ReportItemUpdate(BaseModel):
    classification: Optional[str] = None
    report_title: Optional[str] = None
    report_summary: Optional[str] = None
    bounty_reference: Optional[str] = None
    submission_notes: Optional[str] = None
    policy_snapshot_id: Optional[int] = None


class ReportItemOut(BaseModel):
    id: Optional[int] = None
    finding_id: int
    project_id: int
    policy_snapshot_id: Optional[int] = None
    classification: str = "candidate"
    report_title: str = ""
    report_summary: str = ""
    bounty_reference: str = ""
    submission_notes: str = ""
    quality_gate_pass: bool = False
    quality_gate_issues: List[str] = Field(default_factory=list)
    quality_gate_warnings: List[str] = Field(default_factory=list)
    retest_status: str = "not_retested"
    retest_note: str = ""
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class RetestRequest(BaseModel):
    policy_snapshot_id: Optional[int] = None
    note: str = ""


class RetestRunOut(BaseModel):
    id: int
    finding_id: int
    policy_snapshot_id: Optional[int] = None
    status: str
    http_status: Optional[int] = None
    original_evidence: str = ""
    current_evidence: str = ""
    indicator_matched: bool = False
    note: str = ""
    created_at: datetime
    class Config:
        from_attributes = True


class ScanLogOut(BaseModel):
    id: int
    scan_id: int
    level: str
    message: str
    created_at: datetime
    class Config:
        from_attributes = True


class EndpointOut(BaseModel):
    id: int
    scan_id: int
    url: str
    method: str
    source: str
    has_params: bool
    notes: str
    created_at: datetime
    class Config:
        from_attributes = True


class ScanOut(BaseModel):
    id: int
    project_id: int
    target_id: int
    scan_type: str
    status: str
    profile: str
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    summary: str = ""
    error: str = ""
    progress: int = 0
    pages_scanned: int = 0
    endpoints_found: int = 0
    created_at: datetime
    findings_count: int = 0
    class Config:
        from_attributes = True

# BugHunter Pro platform account schemas (not AuthProfile schemas).
class UserRegister(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    full_name: str = Field(default="", max_length=160)
    password: str = Field(min_length=12, max_length=128)


class UserLogin(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class UserPublic(BaseModel):
    id: int
    email: str
    username: str
    role: str
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_expires_in: int
    user: UserPublic


class RefreshTokenIn(BaseModel):
    refresh_token: str = Field(min_length=32, max_length=512)


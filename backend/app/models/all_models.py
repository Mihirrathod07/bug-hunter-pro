from datetime import datetime
from app.core.time import utcnow_naive
from sqlalchemy import String, Integer, DateTime, Text, Float, ForeignKey, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base



class User(Base):
    # Platform account mapped to the existing users table.
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True, nullable=False)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    global_role: Mapped[str] = mapped_column(String(30), nullable=False, default="user")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    @property
    def role(self) -> str:
        return self.global_role

    @property
    def is_active(self) -> bool:
        return self.status == "active"


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    client_name: Mapped[str] = mapped_column(String(200), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    targets = relationship("Target", back_populates="project", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="project", cascade="all, delete-orphan")
    auth_profiles = relationship("AuthProfile", back_populates="project", cascade="all, delete-orphan")
    policy_snapshots = relationship("PolicySnapshot", back_populates="project", cascade="all, delete-orphan")
    report_items = relationship("ReportItem", back_populates="project", cascade="all, delete-orphan")


class PolicySnapshot(Base):
    """Immutable versioned snapshot of a bounty program / rules of engagement (Phase 6)."""

    __tablename__ = "policy_snapshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    version: Mapped[int] = mapped_column(Integer, default=1)
    program_url: Mapped[str] = mapped_column(String(500), default="")
    allowed_hosts_json: Mapped[str] = mapped_column(Text, default="[]")
    in_scope_paths_json: Mapped[str] = mapped_column(Text, default="[]")
    out_of_scope_paths_json: Mapped[str] = mapped_column(Text, default="[]")
    automated_scanning_allowed: Mapped[bool] = mapped_column(Boolean, default=True)
    max_requests_per_minute: Mapped[int] = mapped_column(Integer, default=0)
    rules_of_engagement: Mapped[str] = mapped_column(Text, default="")
    evidence_requirements: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="policy_snapshots")


class ReportItem(Base):
    """Bounty-ops classification, reportability and quality gate state for one finding."""

    __tablename__ = "report_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True, unique=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    policy_snapshot_id: Mapped[int | None] = mapped_column(ForeignKey("policy_snapshots.id"), nullable=True)
    classification: Mapped[str] = mapped_column(String(30), default="candidate")
    report_title: Mapped[str] = mapped_column(String(300), default="")
    report_summary: Mapped[str] = mapped_column(Text, default="")
    bounty_reference: Mapped[str] = mapped_column(String(200), default="")
    submission_notes: Mapped[str] = mapped_column(Text, default="")
    quality_gate_pass: Mapped[bool] = mapped_column(Boolean, default=False)
    quality_gate_issues_json: Mapped[str] = mapped_column(Text, default="{}")
    retest_status: Mapped[str] = mapped_column(String(30), default="not_retested")
    retest_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    finding = relationship("Finding", back_populates="report_item")
    project = relationship("Project", back_populates="report_items")
    policy_snapshot = relationship("PolicySnapshot")


class RetestRun(Base):
    """Bounded, read-only GET retest of a validated finding after remediation."""

    __tablename__ = "retest_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    policy_snapshot_id: Mapped[int | None] = mapped_column(ForeignKey("policy_snapshots.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="inconclusive")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    original_evidence: Mapped[str] = mapped_column(Text, default="")
    current_evidence: Mapped[str] = mapped_column(Text, default="")
    indicator_matched: Mapped[bool] = mapped_column(Boolean, default=False)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    finding = relationship("Finding", back_populates="retests")


class AuthProfile(Base):
    """Reusable authentication profile for authenticated crawl and role matrix (Phase 4)."""

    __tablename__ = "auth_profiles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(60), default="user")  # admin / user / guest / ...
    mode: Mapped[str] = mapped_column(String(30), default="manual")  # manual | form_login
    login_url: Mapped[str] = mapped_column(String(500), default="")
    username_field: Mapped[str] = mapped_column(String(120), default="")
    password_field: Mapped[str] = mapped_column(String(120), default="")
    username: Mapped[str] = mapped_column(String(200), default="")
    password_secret: Mapped[str] = mapped_column(Text, default="")
    csrf_field: Mapped[str] = mapped_column(String(120), default="")
    headers_json: Mapped[str] = mapped_column(Text, default="{}")
    cookies_json: Mapped[str] = mapped_column(Text, default="{}")
    bearer_token: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    project = relationship("Project", back_populates="auth_profiles")

class AuthSession(Base):
    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    jti: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    refresh_token_hash: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent: Mapped[str] = mapped_column(String(512), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow_naive
    )


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    family_id: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow_naive
    )
class Target(Base):
    __tablename__ = "targets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(200), default="")
    base_url: Mapped[str] = mapped_column(String(500))
    scope_notes: Mapped[str] = mapped_column(Text, default="")
    allow_out_of_scope: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="targets")
    scans = relationship("Scan", back_populates="target")


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    scan_type: Mapped[str] = mapped_column(String(50), default="web")  # web/api/network
    status: Mapped[str] = mapped_column(String(30), default="queued")  # queued/running/completed/failed
    profile: Mapped[str] = mapped_column(String(30), default="safe")
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    pages_scanned: Mapped[int] = mapped_column(Integer, default=0)
    endpoints_found: Mapped[int] = mapped_column(Integer, default=0)
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="scans")
    target = relationship("Target", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    logs = relationship("ScanLog", back_populates="scan", cascade="all, delete-orphan")
    endpoints = relationship("DiscoveredEndpoint", back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(100), default="")
    owasp_category: Mapped[str] = mapped_column(String(120), default="")
    severity: Mapped[str] = mapped_column(String(20), default="info")  # critical/high/medium/low/info
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(30), default="open")  # open/confirmed/false_positive/fixed
    affected_url: Mapped[str] = mapped_column(String(1000), default="")
    method: Mapped[str] = mapped_column(String(10), default="GET")
    parameter: Mapped[str] = mapped_column(String(200), default="")
    payload: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    request_evidence: Mapped[str] = mapped_column(Text, default="")
    response_evidence: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    reproduction: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    validation_note: Mapped[str] = mapped_column(Text, default="")
    fingerprint: Mapped[str] = mapped_column(String(255), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="findings")
    report_item = relationship("ReportItem", back_populates="finding", uselist=False, cascade="all, delete-orphan")
    retests = relationship("RetestRun", back_populates="finding", cascade="all, delete-orphan")


class ScanLog(Base):
    __tablename__ = "scan_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    level: Mapped[str] = mapped_column(String(20), default="info")
    message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="logs")


class DiscoveredEndpoint(Base):
    __tablename__ = "discovered_endpoints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    url: Mapped[str] = mapped_column(String(1000), default="")
    method: Mapped[str] = mapped_column(String(10), default="GET")
    source: Mapped[str] = mapped_column(String(100), default="crawl")
    has_params: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="endpoints")


# ===== recon models (added by fix script) =====
from app.models.recon_subdomain import ReconSubdomain
from app.models.certificate import ReconCertificate
from app.models.recon_dns import ReconDnsRecord
from app.models.http_service import ReconHttpService
from app.models.endpoint import ReconEndpoint
from app.models.tool_execution import ReconToolExecution
from app.models.recon_change import ReconChange


# ===== scope models =====
from app.models.scope_rule import ScopeRule


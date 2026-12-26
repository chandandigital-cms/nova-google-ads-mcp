"""Relational schema (MySQL in production, SQLite in tests), session handling and small helpers.

Timestamps are UTC epoch seconds (BIGINT): portable, cheap to compare, and they make the
compare-and-set state transitions of the plan engine easy to read.
"""
from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from sqlalchemy import (
    JSON, BigInteger, Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint, create_engine, select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import get_settings, redact


def now() -> int:
    return int(time.time())


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


# ------------------------------------------------------------------ people, roles, permissions
class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id: Mapped[int] = mapped_column(ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)


class User(Base):
    """Dashboard users. Role ``administrator`` is the only one allowed to approve plans and change security settings."""
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    totp_sealed: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="active")
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    last_login_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class UserAccountAccess(Base):
    """Account-level permissions for non-administrator users (BOLA protection in the dashboard)."""
    __tablename__ = "user_account_access"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("google_ads_accounts.customer_id", ondelete="CASCADE"), primary_key=True)
    level: Mapped[str] = mapped_column(String(16), default="read")  # read | draft | approve


class WebSession(Base):
    __tablename__ = "sessions"
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf: Mapped[str] = mapped_column(String(64))
    mfa_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    expires_at: Mapped[int] = mapped_column(BigInteger, index=True)
    last_seen_at: Mapped[int] = mapped_column(BigInteger, default=now)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class RateLimit(Base):
    __tablename__ = "rate_limits"
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger)
    count: Mapped[int] = mapped_column(Integer, default=0)


# ------------------------------------------------------------------ Google connections and accounts
class GoogleConnection(Base):
    __tablename__ = "google_connections"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    google_sub: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | error | revoked
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    last_ok_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class OAuthToken(Base):
    """Google OAuth tokens, sealed with AES-256-GCM. AAD = ``<kind>:<connection_id>``."""
    __tablename__ = "oauth_tokens"
    connection_id: Mapped[str] = mapped_column(ForeignKey("google_connections.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)  # refresh | access
    sealed: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)


class OAuthState(Base):
    __tablename__ = "oauth_states"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_hash: Mapped[str] = mapped_column(String(64))
    verifier_sealed: Mapped[str] = mapped_column(Text)
    products: Mapped[list] = mapped_column(JSON, default=list)
    expires_at: Mapped[int] = mapped_column(BigInteger)


class EncryptedCredential(Base):
    """Other secrets an administrator stores (e.g. GA4 Measurement Protocol secrets, SMTP override)."""
    __tablename__ = "encrypted_credentials"
    name: Mapped[str] = mapped_column(String(128), primary_key=True)
    sealed: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)


class AdsAccount(Base):
    __tablename__ = "google_ads_accounts"
    customer_id: Mapped[str] = mapped_column(String(10), primary_key=True)
    connection_id: Mapped[str | None] = mapped_column(ForeignKey("google_connections.id", ondelete="SET NULL"), nullable=True, index=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    currency: Mapped[str | None] = mapped_column(String(3), nullable=True)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    manager: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    login_customer_id: Mapped[str | None] = mapped_column(String(10), nullable=True)
    manager_path: Mapped[list] = mapped_column(JSON, default=list)
    allowed: Mapped[bool] = mapped_column(Boolean, default=False)  # AI access switch
    max_daily_budget_micros: Mapped[int | None] = mapped_column(BigInteger, nullable=True)  # account-level safeguard
    discovered_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)


class ManagerLink(Base):
    __tablename__ = "manager_hierarchy"
    manager_id: Mapped[str] = mapped_column(String(10), primary_key=True)
    client_id: Mapped[str] = mapped_column(String(10), primary_key=True)
    level: Mapped[int] = mapped_column(Integer, default=1)
    connection_id: Mapped[str | None] = mapped_column(ForeignKey("google_connections.id", ondelete="CASCADE"), nullable=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)


# ------------------------------------------------------------------ AI clients and MCP tokens
class AIClient(Base):
    __tablename__ = "ai_clients"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class ApiToken(Base):
    __tablename__ = "mcp_api_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    client_id: Mapped[str | None] = mapped_column(ForeignKey("ai_clients.id", ondelete="CASCADE"), nullable=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str] = mapped_column(String(128))
    scopes: Mapped[list] = mapped_column(JSON)  # subset of read, draft, apply
    accounts: Mapped[list | None] = mapped_column(JSON, nullable=True)  # None = every allowed account
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    grant_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)  # set for OAuth-issued access tokens


# ------------------------------------------------------------------ OAuth 2.1 authorization server for MCP clients (Claude connectors)
class OAuthClient(Base):
    """Dynamically registered MCP clients (RFC 7591). `info` is the SDK's OAuthClientInformationFull as JSON."""
    __tablename__ = "oauth_clients"
    client_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    info: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class OAuthPending(Base):
    """An /authorize request waiting for the administrator's consent in the dashboard (10 minutes)."""
    __tablename__ = "oauth_pending"
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("oauth_clients.client_id", ondelete="CASCADE"))
    params: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[int] = mapped_column(BigInteger)


class OAuthCode(Base):
    """Single-use authorization codes (stored as hashes). Replay of a used code revokes the grant."""
    __tablename__ = "oauth_codes"
    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("oauth_clients.client_id", ondelete="CASCADE"))
    grant_id: Mapped[str] = mapped_column(String(36), index=True)
    data: Mapped[dict] = mapped_column(JSON)  # scopes, accounts, code_challenge, redirect_uri, resource, subject
    expires_at: Mapped[int] = mapped_column(BigInteger)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class OAuthRefresh(Base):
    """Rotating refresh tokens (hashes). A second use of the same token revokes the whole grant."""
    __tablename__ = "oauth_refresh_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("oauth_clients.client_id", ondelete="CASCADE"))
    grant_id: Mapped[str] = mapped_column(String(36), index=True)
    scopes: Mapped[list] = mapped_column(JSON)
    accounts: Mapped[list | None] = mapped_column(JSON, nullable=True)
    resource: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(160), nullable=True)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


# ------------------------------------------------------------------ change management
class ChangePlan(Base):
    __tablename__ = "change_plans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("google_ads_accounts.customer_id"), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    plan_hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(64))
    plan_json: Mapped[dict] = mapped_column(JSON)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    validated_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    validation_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (Index("ix_plans_account_created", "account_id", "created_at"),)


class ChangeApproval(Base):
    __tablename__ = "change_approvals"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    plan_id: Mapped[str] = mapped_column(ForeignKey("change_plans.id", ondelete="CASCADE"), index=True)
    plan_hash: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(16))  # approved | rejected
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    comment: Mapped[str] = mapped_column(String(1000), default="")
    decided_at: Mapped[int] = mapped_column(BigInteger, default=now)
    expires_at: Mapped[int] = mapped_column(BigInteger)


class Execution(Base):
    __tablename__ = "executions"
    plan_id: Mapped[str] = mapped_column(ForeignKey("change_plans.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(24))
    executed_by: Mapped[str] = mapped_column(String(160))
    started_at: Mapped[int] = mapped_column(BigInteger, default=now)
    finished_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    google_response: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    errors_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    report_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class ExecutionResult(Base):
    __tablename__ = "execution_results"
    plan_id: Mapped[str] = mapped_column(ForeignKey("executions.plan_id", ondelete="CASCADE"), primary_key=True)
    operation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(24))
    resource_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    observed: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class CampaignSnapshot(Base):
    """State read from Google before a plan was drafted / executed (proof of what was there)."""
    __tablename__ = "campaign_snapshots"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(String(10), index=True)
    plan_id: Mapped[str | None] = mapped_column(ForeignKey("change_plans.id", ondelete="CASCADE"), nullable=True)
    phase: Mapped[str] = mapped_column(String(16))  # draft | pre_execute | post_execute
    data: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(String(10), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    rows_json: Mapped[list] = mapped_column(JSON)
    window_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now, index=True)


# ------------------------------------------------------------------ reports, audits, recommendations
class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(String(10), index=True)
    kind: Mapped[str] = mapped_column(String(32))  # audit | optimisation | scheduled | custom
    data: Mapped[dict] = mapped_column(JSON)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now, index=True)


class Recommendation(Base):
    """Optimisation-engine recommendations (ours, not Google's)."""
    __tablename__ = "recommendations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(String(10), index=True)
    report_id: Mapped[str | None] = mapped_column(ForeignKey("reports.id", ondelete="CASCADE"), nullable=True)
    rule: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | planned | dismissed
    plan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


# ------------------------------------------------------------------ monitoring
class MonitoringRule(Base):
    __tablename__ = "monitoring_rules"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str | None] = mapped_column(String(10), nullable=True)  # None = every allowed account
    kind: Mapped[str] = mapped_column(String(48))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    frequency: Mapped[str] = mapped_column(String(16), default="daily")  # hourly | daily | weekly | monthly
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    auto_pause: Mapped[bool] = mapped_column(Boolean, default=False)  # needs the global allow_auto_pause setting too
    last_run_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dedupe_key: Mapped[str] = mapped_column(String(255), unique=True)
    rule_id: Mapped[str | None] = mapped_column(ForeignKey("monitoring_rules.id", ondelete="SET NULL"), nullable=True)
    account_id: Mapped[str] = mapped_column(String(10), index=True)
    kind: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(300))
    detail: Mapped[dict] = mapped_column(JSON)
    first_seen: Mapped[int] = mapped_column(BigInteger, default=now)
    last_seen: Mapped[int] = mapped_column(BigInteger, default=now)
    acknowledged_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    resolved_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)


class ScheduledJob(Base):
    __tablename__ = "scheduled_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(32))  # report | audit | monitor
    account_id: Mapped[str | None] = mapped_column(String(10), nullable=True)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    frequency: Mapped[str] = mapped_column(String(16), default="weekly")
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(300), nullable=True)


# ------------------------------------------------------------------ logs, usage, settings
class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    ts: Mapped[int] = mapped_column(BigInteger, default=now, index=True)
    actor_type: Mapped[str] = mapped_column(String(16))  # user | mcp | system
    actor_id: Mapped[str | None] = mapped_column(String(160), nullable=True)
    action: Mapped[str] = mapped_column(String(96), index=True)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16))
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ApiUsage(Base):
    __tablename__ = "api_usage"
    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    metric: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[int] = mapped_column(BigInteger, default=0)


class SystemSetting(Base):
    __tablename__ = "system_settings"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)
    updated_by: Mapped[str | None] = mapped_column(String(160), nullable=True)


class ToolSetting(Base):
    __tablename__ = "tool_settings"
    name: Mapped[str] = mapped_column(String(96), primary_key=True)  # tool name or "category:<ns>"
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (UniqueConstraint("name"),)


# ------------------------------------------------------------------ engine / sessions
_engine = None
_Session: sessionmaker | None = None


def engine():
    global _engine, _Session
    if _engine is None:
        url = get_settings().database_url
        kw: dict[str, Any] = {"pool_pre_ping": True}
        if url.startswith("mysql"):
            kw.update(pool_recycle=1800, isolation_level="READ COMMITTED")
        _engine = create_engine(url, **kw)
        _Session = sessionmaker(_engine, expire_on_commit=False)
    return _engine


def reset_engine() -> None:
    """Used by tests after changing DATABASE_URL."""
    global _engine, _Session
    _engine, _Session = None, None


@contextmanager
def session_scope() -> Iterator[Session]:
    engine()
    assert _Session is not None
    s = _Session()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


# ------------------------------------------------------------------ helpers used everywhere
DEFAULT_SETTINGS: dict[str, Any] = {
    "global_stop": False,
    "require_human_approval": True,
    "max_daily_budget_micros": None,
    "max_budget_increase_pct": 50,
    "allow_auto_pause": False,
    "approval_valid_hours": 24,
    "plan_valid_hours": 24,
}


def get_setting(db: Session, name: str) -> Any:
    row = db.get(SystemSetting, name)
    return row.value if row is not None else DEFAULT_SETTINGS.get(name)


def newest(db: Session, model: Any, order: Any, limit: int, *where: Any) -> list[Any]:
    """Latest rows first. Sorts IDs only: MySQL fails with "Out of sort memory" (1038) when a JSON value is bigger than its sort buffer."""
    pk = model.__mapper__.primary_key[0]
    ids = list(db.scalars(select(pk).where(*where).order_by(order.desc()).limit(limit)))
    rows = {getattr(r, pk.key): r for r in db.scalars(select(model).where(pk.in_(ids)))}
    return [rows[i] for i in ids]


def set_setting(db: Session, name: str, value: Any, by: str | None = None) -> None:
    row = db.get(SystemSetting, name)
    if row is None:
        db.add(SystemSetting(name=name, value=value, updated_by=by, updated_at=now()))
    else:
        row.value, row.updated_by, row.updated_at = value, by, now()


def audit(db: Session, actor_type: str, actor_id: str | None, action: str, outcome: str = "ok",
          target: str | None = None, detail: dict | None = None, ip_hash: str | None = None) -> None:
    db.add(AuditLog(ts=now(), actor_type=actor_type, actor_id=actor_id, action=action, target=target, outcome=outcome,
                    detail=redact(detail) if detail else None, ip_hash=ip_hash))


def add_usage(db: Session, metric: str, amount: int = 1) -> int:
    day = time.strftime("%Y-%m-%d", time.gmtime())
    row = db.get(ApiUsage, (day, metric))
    if row is None:
        row = ApiUsage(day=day, metric=metric, value=0)
        db.add(row)
    row.value += amount
    db.flush()
    return row.value


def usage_today(db: Session) -> dict[str, int]:
    day = time.strftime("%Y-%m-%d", time.gmtime())
    return {r.metric: r.value for r in db.scalars(select(ApiUsage).where(ApiUsage.day == day))}


def dumps(value: Any) -> str:
    return json.dumps(value, default=str)


ROLE_PERMISSIONS = {
    "administrator": ["read", "draft", "approve", "manage_users", "manage_security", "manage_connections", "manage_tools"],
    "analyst": ["read", "draft"],
    "viewer": ["read"],
}


def seed_roles(db: Session) -> None:
    """Idempotent: creates the built-in roles and permissions."""
    perms = {p.name: p for p in db.scalars(select(Permission))}
    for name in {p for ps in ROLE_PERMISSIONS.values() for p in ps} - perms.keys():
        perms[name] = Permission(name=name)
        db.add(perms[name])
    db.flush()
    for role_name, names in ROLE_PERMISSIONS.items():
        role = db.scalar(select(Role).where(Role.name == role_name))
        if role is None:
            role = Role(name=role_name, description=f"Built-in {role_name} role")
            db.add(role)
            db.flush()
            for n in names:
                db.add(RolePermission(role_id=role.id, permission_id=perms[n].id))

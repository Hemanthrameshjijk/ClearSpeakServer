from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, false
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def new_id() -> str:
    return str(uuid.uuid4())


def now() -> datetime:
    return datetime.now(timezone.utc)


class Org(Base):
    __tablename__ = "orgs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | suspended
    seats: Mapped[int] = mapped_column(Integer, default=0)  # how many licenses may be active at once
    paid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    features: Mapped[list] = mapped_column(JSON, default=list)  # what this organisation may put in a license
    seat_price_paise: Mapped[int | None] = mapped_column(Integer, nullable=True)  # None = the server default
    # A renewal with fewer seats takes effect when the period already paid for ends, not at once.
    pending_seats: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pending_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Online licenses: a PC that has not checked in for this many days stops working until it does.
    grace_days: Mapped[int] = mapped_column(Integer, default=3, server_default="3")
    # Shown in every agent's app at its next check-in ("" = none).
    agent_message: Mapped[str] = mapped_column(String(500), default="", server_default="")
    # individual | cloud (ClearSpeak hosts the admin panel) | onprem (the customer runs an Admin Server).
    edition: Mapped[str] = mapped_column(String(12), default="cloud", server_default="cloud")
    # On-prem: the longest license an Admin Server may sign (days), and how long each server certificate lasts. The
    # certificate is renewed at every daily check-in, so cert_days is also how long the server works without the Cloud.
    token_days: Mapped[int] = mapped_column(Integer, default=90, server_default="90")
    cert_days: Mapped[int] = mapped_column(Integer, default=30, server_default="30")


class AdminUser(Base):
    """Someone who logs in to the portal. `org_id` None = super admin (sees every organisation)."""

    __tablename__ = "admin_users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str | None] = mapped_column(ForeignKey("orgs.id"), nullable=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    totp_secret: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(200), default="")
    role: Mapped[str] = mapped_column(String(10), default="admin")  # org users: owner | admin (org_id None = super admin)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    # Part of every session cookie. Raising it (sign-out, password change or reset, switched off) ends all old sessions.
    session_epoch: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class User(Base):
    """A person who will use ClearNAI (an agent). Personal data: name, email, employee id."""

    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(320), default="")
    employee_id: Mapped[str] = mapped_column(String(100), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class License(Base):
    __tablename__ = "licenses"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    device_code: Mapped[str] = mapped_column(String(64))
    devices: Mapped[list] = mapped_column(JSON)
    features: Mapped[list] = mapped_column(JSON)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | replaced | revoked
    replaced_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    revoked_reason: Mapped[str] = mapped_column(String(300), default="")
    issued_by: Mapped[str] = mapped_column(ForeignKey("admin_users.id"))
    token: Mapped[str] = mapped_column(Text)
    # Activated by the app itself: the app checks in and `token` is the latest short-lived token handed to it.
    online: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class ActivationCode(Base):
    """A one-time code an admin gives an agent; the app trades it (with its Device Code) for a license. Only a hash is kept."""

    __tablename__ = "activation_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    features: Mapped[list] = mapped_column(JSON)
    days: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[str] = mapped_column(ForeignKey("admin_users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    device_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class Device(Base):
    """A PC whose app activated itself. It proves who it is with its own Ed25519 key (the private half never leaves the PC)."""

    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    license_id: Mapped[str] = mapped_column(ForeignKey("licenses.id"))
    device_code: Mapped[str] = mapped_column(String(64))
    pubkey: Mapped[str] = mapped_column(String(64))  # base64url, 32 bytes
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | revoked | uninstalled
    app_version: Mapped[str] = mapped_column(String(40), default="")
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ip: Mapped[str] = mapped_column(String(64), default="")
    last_ts: Mapped[int] = mapped_column(Integer, default=0)  # newest check-in time the PC sent; older ones are replays


class AuditLog(Base):
    """Who did what. Never holds tokens or passwords."""

    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    admin_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    org_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(60))
    target_type: Mapped[str] = mapped_column(String(40), default="")
    target_id: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")


class Payment(Base):
    """One purchase. `kind` renew = set the seat count and extend the validity; add_seats = extra seats until the current end date."""

    __tablename__ = "payments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    kind: Mapped[str] = mapped_column(String(12))
    seats: Mapped[int] = mapped_column(Integer)
    months: Mapped[int] = mapped_column(Integer, default=0)
    amount_paise: Mapped[int] = mapped_column(Integer)
    currency: Mapped[str] = mapped_column(String(3), default="INR")
    provider: Mapped[str] = mapped_column(String(20))
    provider_order_id: Mapped[str] = mapped_column(String(100), unique=True)
    provider_payment_id: Mapped[str] = mapped_column(String(100), default="")
    status: Mapped[str] = mapped_column(String(12), default="created")  # created | paid | failed
    created_by: Mapped[str] = mapped_column(ForeignKey("admin_users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ServerActivationCode(Base):
    """One-time code ClearSpeak gives an on-prem customer; their Admin Server trades it for its first certificate."""

    __tablename__ = "server_activation_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("admin_users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deployment_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class Deployment(Base):
    """An on-prem Admin Server, as ClearSpeak Cloud sees it. It proves who it is with its own Ed25519 key."""

    __tablename__ = "deployments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    pubkey: Mapped[str] = mapped_column(String(64), unique=True)  # base64url, 32 bytes
    hostname: Mapped[str] = mapped_column(String(200), default="")
    version: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | revoked
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_checkin_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ip: Mapped[str] = mapped_column(String(64), default="")
    last_ts: Mapped[int] = mapped_column(Integer, default=0)
    seats_used: Mapped[int] = mapped_column(Integer, default=0)
    users: Mapped[int] = mapped_column(Integer, default=0)
    devices_online: Mapped[int] = mapped_column(Integer, default=0)
    health: Mapped[dict] = mapped_column(JSON, default=dict)
    cert_exp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CloudLink(Base):
    """On-prem only, one row: this Admin Server's link to ClearSpeak Cloud and the certificate it signs licenses under."""

    __tablename__ = "cloud_link"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    cloud_url: Mapped[str] = mapped_column(String(300), default="")
    deployment_id: Mapped[str] = mapped_column(String(36), default="")
    org_id: Mapped[str] = mapped_column(String(36), default="")
    status: Mapped[str] = mapped_column(String(20), default="new")  # new | active | suspended | expired | revoked
    chain: Mapped[list] = mapped_column(JSON, default=list)
    cert_exp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    entitlement: Mapped[dict] = mapped_column(JSON, default=dict)
    message: Mapped[str] = mapped_column(String(500), default="")
    last_checkin_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(String(500), default="")
    last_ts: Mapped[int] = mapped_column(Integer, default=0)  # newest request time sent; each request must be newer


# Agent API v2 tables live in their own module; importing it registers them with the same metadata.
from .agent2 import models as _agent2_models  # noqa: E402,F401

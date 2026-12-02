"""Tables of Agent API v2. New tables only: existing ones are linked by id, never changed."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base


def _new_id() -> str:
    from ..models import new_id

    return new_id()


def _now():
    from ..models import now

    return now()


class Team(Base):
    __tablename__ = "teams"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    __table_args__ = (UniqueConstraint("org_id", "name"),)


class UserTeam(Base):
    """Which team a person (agent) is in: at most one."""

    __tablename__ = "user_teams"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    team_id: Mapped[str] = mapped_column(ForeignKey("teams.id"), index=True)


class WindowsLogin(Base):
    """Which person a Windows sign-in (DOMAIN\\user) belongs to, so an enrolling PC finds the right person."""

    __tablename__ = "windows_logins"
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"), primary_key=True)
    windows_user: Mapped[str] = mapped_column(String(200), primary_key=True)  # lower case
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)


class AdminScope(Base):
    """Extra for a sign-in: the teams a Supervisor sees, and recording rights (listen, download, delete)."""

    __tablename__ = "admin_scopes"
    admin_id: Mapped[str] = mapped_column(ForeignKey("admin_users.id"), primary_key=True)
    team_ids: Mapped[list] = mapped_column(JSON, default=list)
    rights: Mapped[list] = mapped_column(JSON, default=list)


class EnrollToken(Base):
    """Lets any PC that has it get a license by itself (installer setting). Only a hash is kept."""

    __tablename__ = "enroll_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    features: Mapped[list] = mapped_column(JSON)
    days: Mapped[int] = mapped_column(Integer)
    team_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=0)  # 0 = no limit (seats still apply)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("admin_users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Policy(Base):
    """What the admin decided, for the whole organisation, a team or one person. `ver` grows on every save in the org."""

    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"), index=True)
    scope: Mapped[str] = mapped_column(String(10))  # org | team | user
    scope_id: Mapped[str] = mapped_column(String(36))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    ver: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    __table_args__ = (UniqueConstraint("org_id", "scope", "scope_id"),)


class AgentNonce(Base):
    """Signed requests already seen (device, timestamp): a recorded request cannot be sent again."""

    __tablename__ = "agent_nonces"
    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    ts_ms: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class AgentEvent(Base):
    __tablename__ = "agent_events"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # made on the PC: uploading again is harmless
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    user_id: Mapped[str] = mapped_column(String(36))
    seq: Mapped[int] = mapped_column(BigInteger, default=0)
    type: Mapped[str] = mapped_column(String(40), index=True)
    ts: Mapped[int] = mapped_column(BigInteger, index=True)  # unix ms, the PC's clock
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    body: Mapped[dict] = mapped_column(JSON, default=dict)


class AgentFile(Base):
    """A log file or a call recording sent by a PC, kept in the data folder."""

    __tablename__ = "agent_files"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    user_id: Mapped[str] = mapped_column(String(36))
    kind: Mapped[str] = mapped_column(String(12))  # log | recording
    name: Mapped[str] = mapped_column(String(200), default="")
    day: Mapped[str] = mapped_column(String(10), default="")
    call_id: Mapped[str] = mapped_column(String(80), default="", index=True)
    fmt: Mapped[str] = mapped_column(String(10), default="")
    path: Mapped[str] = mapped_column(String(500), default="")
    size: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    parts_total: Mapped[int] = mapped_column(Integer, default=1)
    parts: Mapped[list] = mapped_column(JSON, default=list)
    complete: Mapped[bool] = mapped_column(Boolean, default=False)
    start_ms: Mapped[int] = mapped_column(BigInteger, default=0)
    duration_s: Mapped[int] = mapped_column(Integer, default=0)
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Transcript(Base):
    __tablename__ = "transcripts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    device_id: Mapped[str] = mapped_column(String(36))
    user_id: Mapped[str] = mapped_column(String(36))
    call_id: Mapped[str] = mapped_column(String(80), index=True)
    lang: Mapped[str] = mapped_column(String(10), default="en")
    segments: Mapped[list] = mapped_column(JSON, default=list)
    text: Mapped[str] = mapped_column(Text, default="")  # for search
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    __table_args__ = (UniqueConstraint("device_id", "call_id"),)


class AgentLive(Base):
    """The last heartbeat of each PC (what the Live Agents page shows)."""

    __tablename__ = "agent_live"
    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    user_id: Mapped[str] = mapped_column(String(36))
    last_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    state: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")


class AgentCommand(Base):
    __tablename__ = "agent_commands"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    type: Mapped[str] = mapped_column(String(30))
    args: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # None = never
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    detail: Mapped[str] = mapped_column(String(500), default="")


class ListenSession(Base):
    __tablename__ = "listen_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    device_id: Mapped[str] = mapped_column(String(36))
    created_by: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Release(Base):
    __tablename__ = "releases"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    version: Mapped[str] = mapped_column(String(40))
    ring: Mapped[str] = mapped_column(String(12), default="pilot")  # pilot | everyone | off
    notes: Mapped[str] = mapped_column(String(1000), default="")
    path: Mapped[str] = mapped_column(String(500))
    filename: Mapped[str] = mapped_column(String(200), default="")
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    __table_args__ = (UniqueConstraint("org_id", "version"),)


class UpdatePin(Base):
    """The admin's choice for one PC: follow its ring (no row), get one exact version (also older: a roll-back), or
    stay on what it has (hold)."""
    __tablename__ = "update_pins"
    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    mode: Mapped[str] = mapped_column(String(8))  # pin | hold
    version: Mapped[str] = mapped_column(String(40), default="")
    set_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

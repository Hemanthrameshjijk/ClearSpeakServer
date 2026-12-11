"""The ClearSpeak app talking to the server (online licenses), and the admin side of it.

App side (no session; public behind the tunnel):
  POST /v1/agent/activate   one-time activation code + Device Code + the PC's own public key -> license token
  POST /v1/agent/checkin    signed with the PC's key -> status and a fresh short-lived token

An online license's token expires `grace_days` after it was handed out (never later than the license itself), so a PC
must check in to keep working, and a revoked license stops at the next check-in or within the grace days at most.
The license's real end date travels in the token as `lend`.

Admin side (session + CSRF, like the rest of /v1):
  POST /v1/activation-codes          make a one-time code for a person (shown once)
  GET  /v1/devices                   PCs that activated themselves, with last check-in
  POST /v1/devices/{id}/revoke       stop a PC (its license is revoked too)
  PUT  /v1/orgs/{id}/agent-settings  how many days a PC may stay offline
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import keys, security, service, tokens
from .config import settings
from .onprem.link import NotActivated
from .db import get_db
from .models import ActivationCode, AdminUser, AuditLog, Device, License, Org, User

# No 0/O, 1/I/L: the code is read out or typed by hand. 12 characters = about 59 bits.
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LEN = 12
# A check-in carries the PC's clock; one further off than this from the server's is refused (the reply says the server time).
MAX_CLOCK_SKEW = 86400


class ActivateIn(BaseModel):
    code: str = Field(max_length=40)
    device_code: str = Field(max_length=64)
    device_pubkey: str = Field(max_length=64)  # base64url of the 32-byte Ed25519 public key
    app_version: str = Field(default="", max_length=40)


class CodeIn(BaseModel):
    user_id: str
    features: list[str] = Field(default_factory=lambda: list(tokens.FEATURES))
    days: int = 90
    valid_hours: int | None = None


class AgentSettingsIn(BaseModel):
    grace_days: int
    message: str | None = Field(default=None, max_length=500)


class DeviceRevokeIn(BaseModel):
    reason: str = Field(default="", max_length=300)


def normalize_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def hash_code(code: str) -> str:
    return hashlib.sha256(f"clearnai-activation-v1|{normalize_code(code)}".encode()).hexdigest()


def new_code() -> str:
    flat = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))
    return "-".join(flat[i : i + 4] for i in range(0, CODE_LEN, 4))


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def _log(db: Session, request: Request, admin: AdminUser | None, org_id: str | None, action: str, target_type: str = "",
         target_id: str = "", **detail) -> None:
    db.add(AuditLog(admin_id=admin.id if admin else None, org_id=org_id, action=action, target_type=target_type, target_id=target_id,
                    detail=detail, ip=security.client_ip(request)))


def short_token(lic: License, user: User, org: Org, signer, now: int | None = None) -> str:
    """A token for an online license: valid for the organisation's grace days, never past the license's own end."""
    now = int(time.time()) if now is None else now
    lend = int(_aware(lic.expires_at).timestamp())
    grace = max(1, org.grace_days or settings.agent_default_grace_days)
    exp = now + grace * 86400
    # An Admin Server whose certificate ends before this token would: it cannot hand out new tokens after that, so the
    # last ones it makes run to the certificate's end plus its grace days (within the certificate's token days), and the
    # agents do not stop 0-3 days after the certificate ends.
    stop = signer.agents_stop_at() if callable(getattr(signer, "agents_stop_at", None)) else 0
    if stop and getattr(signer, "cert_exp", 0) < exp:
        exp = min(max(exp, stop), now + max(1, org.token_days or 1) * 86400)
    payload = tokens.Payload(lid=lic.id, org=lic.org_id, uid=lic.user_id, name=user.name, dev=list(lic.devices), feat=list(lic.features),
                             iat=now, exp=min(lend, exp), email=user.email or "", orgname=org.name, lend=lend)
    return tokens.build_token(payload, signer.sign, keys.chain_of(signer))


def online_status(dev: Device) -> bool:
    seen = _aware(dev.last_seen_at)
    return bool(seen and seen > datetime.now(timezone.utc) - timedelta(hours=settings.agent_checkin_hours * 2))


def device_out(db: Session, d: Device) -> dict:
    user = db.get(User, d.user_id)
    lic = db.get(License, d.license_id)
    return {
        "id": d.id, "org_id": d.org_id, "user_id": d.user_id, "user_name": user.name if user else "", "license_id": d.license_id,
        "license_status": lic.status if lic else "", "license_end": _aware(lic.expires_at).isoformat() if lic else None,
        "device_code": d.device_code, "status": d.status, "app_version": d.app_version, "activated_at": _aware(d.activated_at).isoformat(),
        "last_seen_at": _aware(d.last_seen_at).isoformat() if d.last_seen_at else None, "last_ip": d.last_ip, "online": online_status(d),
    }


def create_code(db: Session, admin: AdminUser, user: User, features: list[str], days: int, valid_hours: int | None) -> tuple[ActivationCode, str]:
    """Checks now what activation will check again (seats, plan, days), so the admin learns of a problem before the agent does."""
    if not user.active:
        raise HTTPException(409, "That user is switched off.")
    if not (settings.min_days <= days <= settings.max_days):
        raise HTTPException(422, f"days must be between {settings.min_days} and {settings.max_days}.")
    feats = sorted(set(features))
    if not feats or any(f not in tokens.FEATURES for f in feats):
        raise HTTPException(422, f"features must be a non-empty subset of {list(tokens.FEATURES)}.")
    service.check_can_issue(db, db.get(Org, user.org_id), feats, days)
    hours = valid_hours or settings.activation_code_hours
    if not 1 <= hours <= 24 * 30:
        raise HTTPException(422, "An activation code can stay valid for 1 hour to 30 days.")
    code = new_code()
    row = ActivationCode(org_id=user.org_id, user_id=user.id, code_hash=hash_code(code), features=feats, days=days, created_by=admin.id,
                         expires_at=datetime.now(timezone.utc) + timedelta(hours=hours))
    db.add(row)
    return row, code


def revoke_device(db: Session, dev: Device, reason: str) -> None:
    """The PC stops at its next check-in (or when its short token runs out): device and its license are both revoked."""
    dev.status = "revoked"
    from .agent2.api import close_problem  # here: agent2.api imports this module

    close_problem(db, dev, datetime.now(timezone.utc))  # it never sends another heartbeat to clear it
    lic = db.get(License, dev.license_id)
    if lic and lic.status == "active":
        lic.status, lic.revoked_reason = "revoked", reason or "device revoked"


def set_agent_settings(org: Org, grace_days: int, message: str | None) -> None:
    if not 1 <= grace_days <= 30:
        raise HTTPException(422, "A PC may stay offline for 1 to 30 days.")
    org.grace_days = grace_days
    if message is not None:
        org.agent_message = " ".join(message.split())[:500]


def register(app: FastAPI, issue) -> None:
    """`issue` is main's _issue(db, request, admin, user, device_code, features, days) -> License."""

    # ---- app side -----------------------------------------------------------------------------------------
    @app.post("/v1/agent/activate")
    def activate(body: ActivateIn, request: Request, db: Session = Depends(get_db)):
        ip = security.client_ip(request)
        if security.ip_blocked(ip):
            raise HTTPException(429, "Too many wrong attempts from this network. Try again later.")
        bad = HTTPException(400, "That activation code is not valid, has expired or was already used. Ask your admin for a new one.")
        row = db.scalar(select(ActivationCode).where(ActivationCode.code_hash == hash_code(body.code)))
        now = datetime.now(timezone.utc)
        if not row or row.used_at is not None or _aware(row.expires_at) <= now:
            security.ip_failed(ip)
            _log(db, request, None, row.org_id if row else None, "agent_activate_failed", "activation_code", row.id if row else "")
            db.commit()
            raise bad
        try:
            pub = tokens.b64d(body.device_pubkey)
            Ed25519PublicKey.from_public_bytes(pub)
        except ValueError:
            raise HTTPException(422, "The app sent a bad device key.") from None
        # Claim the code first, in one conditional update: two PCs racing with the same code cannot both win.
        # If issuing fails below (no seat free, ...), nothing is committed and the code stays unused.
        claimed = db.execute(update(ActivationCode).where(ActivationCode.id == row.id, ActivationCode.used_at.is_(None)).values(used_at=now))
        if claimed.rowcount != 1:
            raise bad
        user, admin = db.get(User, row.user_id), db.get(AdminUser, row.created_by)
        # The same checks as an admin issuing by hand: user switched on, seats free, plan, subscription paid, valid Device Code.
        lic = issue(db, request, admin, user, body.device_code, row.features, row.days)
        org = db.get(Org, lic.org_id)
        lic.online = True
        lic.token = short_token(lic, user, org, app.state.keys)
        dev = Device(org_id=lic.org_id, user_id=user.id, license_id=lic.id, device_code=lic.device_code, pubkey=tokens.b64e(pub),
                     app_version=body.app_version.strip(), last_seen_at=now, last_ip=ip, last_ts=0)  # 0: the PC's clock may run behind the server's
        db.add(dev)
        db.flush()
        row.device_id = dev.id
        _log(db, request, None, lic.org_id, "agent_activate", "device", dev.id, license_id=lic.id, user_id=user.id, app_version=dev.app_version)
        db.commit()
        return {"device_id": dev.id, "license_id": lic.id, "token": lic.token, "server_time": int(now.timestamp()),
                "checkin_hours": settings.agent_checkin_hours, "license_end": _aware(lic.expires_at).isoformat()}

    @app.post("/v1/agent/checkin")
    async def checkin(request: Request, db: Session = Depends(get_db)):
        """Body: compact JSON {device_id, ts, app_version}; header X-Signature: base64url Ed25519 signature of the exact body
        bytes with the PC's key. `ts` must be newer than the last check-in (a recorded request cannot be played again)."""
        ip = security.client_ip(request)
        if security.ip_blocked(ip):
            raise HTTPException(429, "Too many wrong attempts from this network. Try again later.")
        raw = await request.body()
        if len(raw) > 4096:
            raise HTTPException(413, "Too large.")
        unknown = HTTPException(401, "This PC is not known to the server. Activate ClearSpeak again.")
        try:
            data = json.loads(raw)
            device_id, ts = str(data["device_id"]), int(data["ts"])
            version = str(data.get("app_version", ""))[:40]
            sig = tokens.b64d(request.headers.get("x-signature", ""))
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, "Bad check-in.") from None
        dev = db.get(Device, device_id)
        if not dev:
            security.ip_failed(ip)
            raise unknown
        try:
            Ed25519PublicKey.from_public_bytes(tokens.b64d(dev.pubkey)).verify(sig, raw)
        except (InvalidSignature, ValueError):
            security.ip_failed(ip)
            _log(db, request, None, dev.org_id, "agent_checkin_bad_signature", "device", dev.id)
            db.commit()
            raise unknown from None
        now = int(time.time())
        if abs(ts - now) > MAX_CLOCK_SKEW:
            raise HTTPException(409, f"This PC's clock is wrong. Set the date and time automatically and try again. server_time={now}")
        if ts <= dev.last_ts:
            raise HTTPException(409, "This check-in was already received.")
        dev.last_ts, dev.last_seen_at, dev.last_ip, dev.app_version = ts, datetime.now(timezone.utc), ip, version or dev.app_version
        out = {"server_time": now, "checkin_hours": settings.agent_checkin_hours, "min_app_version": settings.agent_min_version}

        lic = db.get(License, dev.license_id)
        # An admin renewed or changed the license by hand: follow it to the license now in force for this PC.
        hops = 0
        while lic and lic.status == "replaced" and lic.replaced_by and hops < 50:
            lic, hops = db.get(License, lic.replaced_by), hops + 1
        org = db.get(Org, dev.org_id)
        user = db.get(User, dev.user_id)
        if dev.status != "active" or not lic or lic.status != "active" or not user or not user.active:
            status = "revoked"
        elif lic.device_code != dev.device_code:
            status = "moved"  # the license was moved to another PC
        elif org.status != "active":
            status = "suspended"
        elif _aware(lic.expires_at) <= datetime.now(timezone.utc):
            status = "expired"
        else:
            status = "active"
        out["status"] = status
        if org and org.agent_message:
            out["message"] = org.agent_message
        if status == "active":
            if dev.license_id != lic.id:
                dev.license_id = lic.id
            lic.online = True
            try:
                lic.token = short_token(lic, user, org, app.state.keys, now)
                out["token"] = lic.token
            except NotActivated:
                pass  # Admin Server without a valid certificate: the PC keeps the token it has and asks again later
            out["license_end"] = _aware(lic.expires_at).isoformat()
        db.commit()
        return out

    # ---- admin side ---------------------------------------------------------------------------------------
    @app.post("/v1/activation-codes", status_code=201)
    def make_code(body: CodeIn, request: Request, admin: AdminUser = Depends(security.current_admin), db: Session = Depends(get_db)):
        user = db.get(User, body.user_id)
        if not user:
            raise HTTPException(404, "No such user.")
        security.scope_org(admin, user.org_id)
        row, code = create_code(db, admin, user, body.features, body.days, body.valid_hours)
        db.flush()
        _log(db, request, admin, user.org_id, "activation_code_create", "activation_code", row.id, user_id=user.id, days=body.days)
        db.commit()
        return {"id": row.id, "code": code, "user_id": user.id, "expires_at": _aware(row.expires_at).isoformat(), "days": row.days,
                "features": row.features}

    @app.get("/v1/devices")
    def list_devices(admin: AdminUser = Depends(security.current_admin), db: Session = Depends(get_db)):
        q = select(Device) if admin.org_id is None else select(Device).where(Device.org_id == admin.org_id)
        return [device_out(db, d) for d in db.scalars(q.order_by(Device.activated_at.desc()))]

    @app.post("/v1/devices/{device_id}/revoke")
    def revoke(device_id: str, body: DeviceRevokeIn, request: Request, admin: AdminUser = Depends(security.current_admin),
               db: Session = Depends(get_db)):
        dev = db.get(Device, device_id)
        if not dev:
            raise HTTPException(404, "No such device.")
        security.scope_org(admin, dev.org_id)
        revoke_device(db, dev, body.reason)
        _log(db, request, admin, dev.org_id, "device_revoke", "device", dev.id, reason=body.reason)
        db.commit()
        return device_out(db, dev)

    @app.put("/v1/orgs/{org_id}/agent-settings")
    def agent_settings(org_id: str, body: AgentSettingsIn, request: Request, admin: AdminUser = Depends(security.current_admin),
                       db: Session = Depends(get_db)):
        org = db.get(Org, org_id)
        if not org:
            raise HTTPException(404, "No such organisation.")
        security.scope_org(admin, org_id)
        service.require_owner(admin)
        set_agent_settings(org, body.grace_days, body.message)
        _log(db, request, admin, org.id, "org_agent_settings", "org", org.id, grace_days=org.grace_days, message=org.agent_message)
        db.commit()
        return {"id": org.id, "grace_days": org.grace_days, "message": org.agent_message}

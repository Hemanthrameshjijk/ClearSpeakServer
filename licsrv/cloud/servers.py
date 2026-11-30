"""On-prem Admin Servers, seen from ClearSpeak Cloud: one-time server activation codes, the activation itself, the daily
signed check-in that renews the server's certificate, and the offline (file) renewal for air-gapped sites.

The certificate (CLNCRT1, kind "org") says which organisation the server may license, which features, how many seats
and the longest license; the ClearSpeak app checks it (root key -> [cloud key] -> server key -> token)."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import agent_api, keys, security, service, tokens
from ..config import settings
from ..db import get_db
from ..models import AdminUser, AuditLog, Deployment, Org, ServerActivationCode

MAX_CLOCK_SKEW = 86400
MAX_BODY = 16384


class ServerActivateIn(BaseModel):
    code: str = Field(max_length=40)
    server_pubkey: str = Field(max_length=64)
    hostname: str = Field(default="", max_length=200)
    version: str = Field(default="", max_length=40)


class DeploymentRevokeIn(BaseModel):
    reason: str = Field(default="", max_length=300)


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def hash_code(code: str) -> str:
    return hashlib.sha256(f"clearnai-server-activation-v1|{agent_api.normalize_code(code)}".encode()).hexdigest()


def _log(db: Session, request: Request | None, admin: AdminUser | None, org_id: str | None, action: str, target_id: str = "", **detail) -> None:
    db.add(AuditLog(admin_id=admin.id if admin else None, org_id=org_id, action=action, target_type="deployment", target_id=target_id,
                    detail=detail, ip=security.client_ip(request) if request else ""))


def require_onprem_org(org: Org | None) -> Org:
    if not org:
        raise HTTPException(404, "No such organisation.")
    if org.edition != "onprem":
        raise HTTPException(409, "This organisation is not an On-Prem customer. Set its edition to On-Prem first.")
    return org


def create_server_code(db: Session, admin: AdminUser, org: Org) -> tuple[ServerActivationCode, str]:
    require_onprem_org(org)
    if admin.org_id is not None:
        raise HTTPException(403, "Only ClearSpeak staff can make Admin Server codes.")
    code = agent_api.new_code()
    row = ServerActivationCode(org_id=org.id, code_hash=hash_code(code), created_by=admin.id,
                               expires_at=datetime.now(timezone.utc) + timedelta(hours=settings.server_code_hours))
    db.add(row)
    db.flush()
    return row, code


def entitlement(org: Org) -> dict:
    until = _aware(org.paid_until)
    return {"org_id": org.id, "name": org.name, "status": org.status, "seats": service.seats_now(org), "features": sorted(org.features or []),
            "paid_until": until.isoformat() if until else None, "token_days": org.token_days, "cert_days": org.cert_days,
            "grace_days": org.grace_days}


def org_status(org: Org, dep: Deployment) -> str:
    if dep.status != "active":
        return "revoked"
    if org.status != "active":
        return "suspended"
    until = _aware(org.paid_until)
    if not until or until <= datetime.now(timezone.utc):
        return "expired"
    return "active"


def make_certificate(org: Org, dep: Deployment, signer, now: int) -> tuple[list[str], int]:
    """The chain an Admin Server signs under: the Cloud's own chain plus a fresh org certificate for the server's key."""
    until = int(_aware(org.paid_until).timestamp())
    exp = min(until, now + max(1, org.cert_days) * 86400)
    cert = tokens.Cert(kind="org", key=dep.pubkey, iat=now, exp=exp, cid=f"{dep.id}:{now}", org=org.id, orgname=org.name,
                       feat=sorted(org.features or []), seats=service.seats_now(org), tdays=max(1, org.token_days))
    return keys.chain_of(signer) + [tokens.build_cert(cert, signer.sign)], exp


def reply_for(db: Session, org: Org, dep: Deployment, signer) -> dict:
    """What the server gets back from activation, check-in and offline renewal."""
    now = int(time.time())
    status = org_status(org, dep)
    out = {"deployment_id": dep.id, "status": status, "server_time": now, "checkin_hours": settings.server_checkin_hours,
           "entitlement": entitlement(org)}
    if status == "active":
        out["chain"], exp = make_certificate(org, dep, signer, now)
        dep.cert_exp = datetime.fromtimestamp(exp, timezone.utc)
        out["cert_exp"] = exp
    return out


def deployment_out(d: Deployment) -> dict:
    return {
        "id": d.id, "org_id": d.org_id, "hostname": d.hostname, "version": d.version, "status": d.status,
        "activated_at": _aware(d.activated_at).isoformat(), "last_checkin_at": _aware(d.last_checkin_at).isoformat() if d.last_checkin_at else None,
        "last_ip": d.last_ip, "seats_used": d.seats_used, "users": d.users, "devices_online": d.devices_online,
        "cert_exp": _aware(d.cert_exp).isoformat() if d.cert_exp else None, "health": d.health or {},
    }


def activate(db: Session, body: ServerActivateIn, ip: str, signer) -> dict:
    bad = HTTPException(400, "That Admin Server activation code is not valid, has expired or was already used. Ask ClearSpeak for a new one.")
    row = db.scalar(select(ServerActivationCode).where(ServerActivationCode.code_hash == hash_code(body.code)))
    now = datetime.now(timezone.utc)
    if not row or row.used_at is not None or _aware(row.expires_at) <= now:
        security.ip_failed(ip)
        raise bad
    try:
        pub = tokens.b64d(body.server_pubkey)
        Ed25519PublicKey.from_public_bytes(pub)
    except ValueError:
        raise HTTPException(422, "Bad server key.") from None
    if db.scalar(select(Deployment).where(Deployment.pubkey == tokens.b64e(pub))):
        raise HTTPException(409, "This server key is already activated.")
    org = require_onprem_org(db.get(Org, row.org_id))
    claimed = db.execute(
        ServerActivationCode.__table__.update()
        .where(ServerActivationCode.id == row.id, ServerActivationCode.used_at.is_(None))
        .values(used_at=now)
    ).rowcount
    if claimed != 1:
        raise bad
    dep = Deployment(org_id=org.id, pubkey=tokens.b64e(pub), hostname=body.hostname.strip(), version=body.version.strip(),
                     last_checkin_at=now, last_ip=ip, last_ts=0, health={})
    db.add(dep)
    db.flush()
    row.deployment_id = dep.id
    out = reply_for(db, org, dep, signer)
    return out


def checkin(db: Session, raw: bytes, sig_text: str, ip: str, signer, offline: bool = False) -> tuple[dict, Deployment]:
    """`raw`: compact JSON {deployment_id, ts, version, seats_used, users, devices_online, health}, signed with the
    server's key. A request (online or as a file) cannot be used twice: `ts` must grow."""
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "Too large.")
    unknown = HTTPException(401, "This Admin Server is not known to ClearSpeak Cloud. Activate it again.")
    try:
        data = json.loads(raw)
        dep_id, ts = str(data["deployment_id"]), int(data["ts"])
        sig = tokens.b64d(sig_text)
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, "Bad check-in.") from None
    dep = db.get(Deployment, dep_id)
    if not dep:
        security.ip_failed(ip)
        raise unknown
    try:
        Ed25519PublicKey.from_public_bytes(tokens.b64d(dep.pubkey)).verify(sig, raw)
    except (InvalidSignature, ValueError):
        security.ip_failed(ip)
        raise unknown from None
    now = int(time.time())
    # A renewal file may be carried in days later; a live check-in must be about now.
    if not offline and abs(ts - now) > MAX_CLOCK_SKEW:
        raise HTTPException(409, f"This server's clock is wrong. Set the date and time automatically. server_time={now}")
    if offline and (ts > now + MAX_CLOCK_SKEW or ts < now - 30 * 86400):
        raise HTTPException(409, "This renewal request is too old. Make a new one on the Admin Server.")
    if ts <= dep.last_ts:
        raise HTTPException(409, "This check-in was already received.")

    def num(k):
        try:
            return max(0, int(data.get(k, 0)))
        except (TypeError, ValueError):
            return 0

    health = data.get("health") if isinstance(data.get("health"), dict) else {}
    dep.last_ts, dep.last_checkin_at, dep.last_ip = ts, datetime.now(timezone.utc), ip
    dep.version = str(data.get("version", ""))[:40] or dep.version
    dep.seats_used, dep.users, dep.devices_online = num("seats_used"), num("users"), num("devices_online")
    dep.health = {str(k)[:40]: v for k, v in list(health.items())[:30] if isinstance(v, (int, float, str, bool))}
    org = db.get(Org, dep.org_id)
    return reply_for(db, org, dep, signer), dep


def revoke(db: Session, dep: Deployment) -> None:
    """The server gets no new certificate; licenses it already made run to their own end (at most token_days)."""
    dep.status = "revoked"


def register(app: FastAPI) -> None:
    def signer():
        return app.state.keys

    def staff(admin: AdminUser) -> None:
        if admin.org_id is not None:
            raise HTTPException(403, "Only ClearSpeak staff can do that.")

    # ---- Admin Server side ------------------------------------------------------------------------------
    @app.post("/v1/server/activate")
    def server_activate(body: ServerActivateIn, request: Request, db: Session = Depends(get_db)):
        ip = security.client_ip(request)
        if security.ip_blocked(ip):
            raise HTTPException(429, "Too many wrong attempts from this network. Try again later.")
        try:
            out = activate(db, body, ip, signer())
        except HTTPException as e:
            db.rollback()
            _log(db, request, None, None, "server_activate_failed", detail=str(e.detail)[:200])
            db.commit()
            raise
        _log(db, request, None, out["entitlement"]["org_id"], "server_activate", out["deployment_id"], hostname=body.hostname, version=body.version)
        db.commit()
        return out

    @app.post("/v1/server/checkin")
    async def server_checkin(request: Request, db: Session = Depends(get_db)):
        ip = security.client_ip(request)
        if security.ip_blocked(ip):
            raise HTTPException(429, "Too many wrong attempts from this network. Try again later.")
        raw = await request.body()
        out, dep = checkin(db, raw, request.headers.get("x-signature", ""), ip, signer())
        db.commit()
        return out

    # ---- Super Admin side ---------------------------------------------------------------------------------
    @app.post("/v1/orgs/{org_id}/server-codes", status_code=201)
    def make_server_code(org_id: str, request: Request, admin: AdminUser = Depends(security.current_admin), db: Session = Depends(get_db)):
        staff(admin)
        row, code = create_server_code(db, admin, db.get(Org, org_id))
        _log(db, request, admin, org_id, "server_code_create", row.id)
        db.commit()
        return {"id": row.id, "code": code, "org_id": org_id, "expires_at": _aware(row.expires_at).isoformat()}

    @app.get("/v1/deployments")
    def list_deployments(org_id: str | None = None, admin: AdminUser = Depends(security.current_admin), db: Session = Depends(get_db)):
        staff(admin)
        q = select(Deployment).order_by(Deployment.activated_at.desc())
        if org_id:
            q = q.where(Deployment.org_id == org_id)
        return [deployment_out(d) for d in db.scalars(q)]

    @app.post("/v1/deployments/{dep_id}/revoke")
    def revoke_deployment(dep_id: str, body: DeploymentRevokeIn, request: Request, admin: AdminUser = Depends(security.current_admin),
                          db: Session = Depends(get_db)):
        staff(admin)
        dep = db.get(Deployment, dep_id)
        if not dep:
            raise HTTPException(404, "No such Admin Server.")
        revoke(db, dep)
        _log(db, request, admin, dep.org_id, "deployment_revoke", dep.id, reason=body.reason)
        db.commit()
        return deployment_out(dep)


def offline_answer(db: Session, text: str, org_id: str, ip: str, signer) -> tuple[str, Deployment]:
    """Air-gapped renewal: the request file the Admin Server made (CLNREQ1) in, the answer file (CLNRSP1) out."""
    t = text.strip()
    if not t.startswith("CLNREQ1."):
        raise HTTPException(422, "That is not an Admin Server renewal request (it starts with CLNREQ1.).")
    try:
        d = json.loads(tokens.b64d(t[len("CLNREQ1."):]))
        raw, sig = tokens.b64d(d["body"]), str(d["sig"])
        claimed = str(json.loads(raw)["deployment_id"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, "That renewal request is damaged. Copy it again.") from None
    dep = db.get(Deployment, claimed)
    if not dep or dep.org_id != org_id:
        raise HTTPException(404, "That request is from an Admin Server of another organisation.")
    out, dep = checkin(db, raw, sig, ip, signer, offline=True)
    return "CLNRSP1." + tokens.b64e(json.dumps(out, separators=(",", ":")).encode()), dep

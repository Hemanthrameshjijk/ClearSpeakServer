"""Signed agent requests (docs/agent-api-v2.md, "Signed requests"): the PC signs method, path, time and the body's
hash with its device key. A request is accepted once, within 10 minutes of the server's clock."""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException, Request
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import security, tokens
from ..models import Device
from .models import AgentNonce

WINDOW_MS = 10 * 60 * 1000
_last_sweep = [0.0]


def signing_string(method: str, path_and_query: str, ts_ms: int | str, body: bytes) -> bytes:
    return f"{method.upper()}\n{path_and_query}\n{ts_ms}\n{hashlib.sha256(body).hexdigest()}".encode()


def path_and_query(request: Request) -> str:
    q = request.url.query
    return request.url.path + (f"?{q}" if q else "")


async def verify(request: Request, db: Session, max_body: int) -> tuple[Device, bytes]:
    """The device that signed this request, and its body. 401 for a bad or unknown signer, 409 for a replay."""
    ip = security.client_ip(request)
    if security.ip_blocked(ip):
        raise HTTPException(429, "Too many wrong attempts from this network. Try again later.")
    raw = await request.body()
    if len(raw) > max_body:
        raise HTTPException(413, "Too large.")
    unknown = HTTPException(401, "This PC is not known to the server or was switched off. Activate ClearSpeak again.")
    dev_id = request.headers.get("x-device-id", "")
    try:
        ts = int(request.headers.get("x-timestamp", ""))
        sig = tokens.b64d(request.headers.get("x-signature", ""))
    except ValueError:
        raise HTTPException(401, "Missing or bad signature.") from None
    dev = db.get(Device, dev_id) if dev_id else None
    if not dev or dev.status != "active":
        security.ip_failed(ip)
        raise unknown
    try:
        Ed25519PublicKey.from_public_bytes(tokens.b64d(dev.pubkey)).verify(sig, signing_string(request.method, path_and_query(request), ts, raw))
    except (InvalidSignature, ValueError):
        security.ip_failed(ip)
        raise unknown from None
    now_ms = int(time.time() * 1000)
    if abs(ts - now_ms) > WINDOW_MS:
        raise HTTPException(409, f"This PC's clock is wrong. Set the date and time automatically. server_time={now_ms // 1000}")
    db.add(AgentNonce(device_id=dev.id, ts_ms=ts))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This request was already received.") from None
    _sweep(db)
    return dev, raw


def _sweep(db: Session) -> None:
    """Forget nonces older than the window (at most once a minute)."""
    if time.time() - _last_sweep[0] < 60:
        return
    _last_sweep[0] = time.time()
    db.execute(delete(AgentNonce).where(AgentNonce.seen_at < datetime.now(timezone.utc) - timedelta(milliseconds=2 * WINDOW_MS)))

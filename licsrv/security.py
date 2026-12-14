"""Admin authentication: argon2 passwords, signed session cookie with a CSRF token, lockout."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import AdminUser

COOKIE = "licsrv_session"
_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("use a password of at least 12 characters")
    return _hasher.hash(password)


def check_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def new_totp_secret() -> str:
    """Fills the old `totp_secret` column (it cannot be empty). Sign-in no longer uses an authenticator code."""
    return pyotp.random_base32()


def credentials_ok(admin: AdminUser, password: str) -> bool:
    """Sign-in is email + password only."""
    return check_password(admin.password_hash, password)


def _serializer() -> URLSafeTimedSerializer:
    if len(settings.session_secret) < 32:
        raise RuntimeError("LICSRV_SESSION_SECRET must be set to a random value of at least 32 characters")
    return URLSafeTimedSerializer(settings.session_secret, salt="licsrv-session")


def make_session(admin: AdminUser, remember: bool = False) -> tuple[str, str]:
    """(cookie value, csrf token). The cookie carries the admin's session counter, so raising it ends this session.
    remember ("Keep me signed in on this device"): good for settings.remember_days instead of settings.session_hours."""
    csrf = secrets.token_urlsafe(24)
    data = {"a": admin.id, "c": csrf, "e": admin.session_epoch or 0}
    if remember:
        data["r"] = 1
    return _serializer().dumps(data), csrf


def session_seconds(remember: bool) -> int:
    return settings.remember_days * 86400 if remember else settings.session_hours * 3600


def session_valid(admin: AdminUser | None, data: dict) -> bool:
    return bool(admin and admin.active and data.get("e", 0) == (admin.session_epoch or 0))


def end_sessions(admin: AdminUser) -> None:
    """Every cookie issued so far stops working (the caller commits)."""
    admin.session_epoch = (admin.session_epoch or 0) + 1


def read_session(cookie: str | None) -> dict | None:
    if not cookie:
        return None
    try:
        data, made = _serializer().loads(cookie, max_age=session_seconds(True), return_timestamp=True)
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(data, dict):
        return None
    age = datetime.now(timezone.utc).timestamp() - made.timestamp()
    return data if age <= session_seconds(bool(data.get("r"))) else None


# ---- sign-in attempts per network address (in memory; one server process) ----------------------------------
_ip_failures: dict[str, list[float]] = {}
_ip_lock = threading.Lock()


def _recent(ip: str) -> list[float]:
    cutoff = time.monotonic() - settings.login_ip_window_minutes * 60
    hits = [t for t in _ip_failures.get(ip, []) if t > cutoff]
    if hits:
        _ip_failures[ip] = hits
    else:
        _ip_failures.pop(ip, None)
    return hits


def ip_blocked(ip: str) -> bool:
    with _ip_lock:
        return len(_recent(ip)) >= settings.max_failed_logins_per_ip


def ip_failed(ip: str) -> None:
    with _ip_lock:
        _recent(ip)
        _ip_failures.setdefault(ip, []).append(time.monotonic())
        if len(_ip_failures) > 50_000:  # keep memory bounded under a spray from many addresses
            _ip_failures.pop(next(iter(_ip_failures)))


def client_ip(request: Request) -> str:
    """The visitor's address. Behind a trusted proxy or tunnel (settings.trusted_proxies) it comes from the header the
    proxy adds; from anyone else those headers are ignored, so they cannot be used to dodge the per-address limits."""
    peer = request.client.host if request.client else "unknown"
    trusted = {a.strip() for a in settings.trusted_proxies.split(",") if a.strip()}
    if peer in trusted:
        fwd = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for", "").split(",")[-1]
        fwd = fwd.strip()
        if fwd:
            return fwd[:64]
    return peer


def is_locked(admin: AdminUser) -> bool:
    return bool(admin.locked_until and _aware(admin.locked_until) > datetime.now(timezone.utc))


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def register_failure(db: Session, admin: AdminUser) -> None:
    admin.failed_logins += 1
    if admin.failed_logins >= settings.max_failed_logins:
        admin.locked_until = datetime.now(timezone.utc) + timedelta(minutes=settings.lockout_minutes)
        admin.failed_logins = 0
    db.commit()


def current_admin(request: Request, db: Session = Depends(get_db)) -> AdminUser:
    data = read_session(request.cookies.get(COOKIE))
    if not data:
        raise HTTPException(401, "Sign in first.")
    admin = db.get(AdminUser, data["a"])
    if not session_valid(admin, data):
        raise HTTPException(401, "Sign in first.")
    if admin.must_change_password:
        raise HTTPException(403, "Change your password first (sign in on the website).")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent, data["c"]):
            raise HTTPException(403, "Missing or wrong CSRF token.")
    return admin


def scope_org(admin: AdminUser, org_id: str) -> None:
    """Org admins may only touch their own organisation; super admins (org_id None) may touch any."""
    if admin.org_id is not None and admin.org_id != org_id:
        raise HTTPException(403, "That belongs to another organisation.")

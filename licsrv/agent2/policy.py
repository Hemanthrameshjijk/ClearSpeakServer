"""Policies: what each agent may use and how the app behaves. Organisation default <- team <- person (the more specific
wins), never more than the plan's features. Signed as CLNPOL1 with the key that signs the PC's licenses, so the app can
check it and an edited settings file unlocks nothing."""

from __future__ import annotations

import copy
import json
import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import tokens
from ..models import Org
from .models import Policy, UserTeam

PREFIX = "CLNPOL1."
MODES = ("off", "on", "agent")
SETTINGS = {
    # name: (default, kind, allowed)
    "settings_password": (False, bool, None),
    "can_quit": (True, bool, None),
    "preshift": ("optional", str, ("off", "optional", "required")),
    "recording": ("never", str, ("never", "always", "agent")),
    "transcript_upload": (False, bool, None),
    "log_upload": (True, bool, None),
    "outbox_mb": (50, int, (5, 2000)),
    "recording_disk_mb": (2048, int, (100, 100000)),
    "update_ring": ("everyone", str, ("pilot", "everyone", "pinned")),
    "show_listen_notice": (True, bool, None),
}
SETTING_LABELS = {
    "settings_password": "Settings need the admin password",
    "can_quit": "Agent can quit ClearSpeak",
    "preshift": "Pre-shift voice check",
    "recording": "Call recording",
    "transcript_upload": "Send transcripts to this server",
    "log_upload": "Send app logs to this server",
    "outbox_mb": "Offline storage for events (MB)",
    "recording_disk_mb": "Offline storage for recordings (MB)",
    "update_ring": "Update ring",
    "show_listen_notice": "Show \"Supervisor listening\" to the agent",
}


def defaults(features: list[str]) -> dict:
    return {"features": {f: {"mode": "agent", "default": True} for f in tokens.FEATURES},
            "settings": {k: v[0] for k, v in SETTINGS.items()}}


def clean(data: dict) -> dict:
    """Keeps only known, valid values (what a form or an API may store for one level)."""
    out: dict = {"features": {}, "settings": {}}
    for f, rule in (data.get("features") or {}).items():
        if f in tokens.FEATURES and isinstance(rule, dict) and rule.get("mode") in MODES:
            r = {"mode": rule["mode"]}
            if "default" in rule:
                r["default"] = bool(rule["default"])
            out["features"][f] = r
    for k, v in (data.get("settings") or {}).items():
        if k not in SETTINGS:
            continue
        _, kind, allowed = SETTINGS[k]
        try:
            v = kind(v) if kind is not bool else (v if isinstance(v, bool) else str(v).lower() in ("1", "true", "on", "yes"))
        except (TypeError, ValueError):
            continue
        if kind is str and allowed and v not in allowed:
            continue
        if kind is int and allowed and not allowed[0] <= v <= allowed[1]:
            continue
        out["settings"][k] = v
    return out


def merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for f, rule in (over.get("features") or {}).items():
        out["features"].setdefault(f, {}).update(rule)
    out["settings"].update(over.get("settings") or {})
    return out


def team_of(db: Session, user_id: str) -> str | None:
    row = db.get(UserTeam, user_id)
    return row.team_id if row else None


def effective(db: Session, org: Org, user_id: str) -> tuple[dict, int]:
    """(policy for this person, version). Features outside the plan are off."""
    rows = {(p.scope, p.scope_id): p for p in db.scalars(select(Policy).where(Policy.org_id == org.id))}
    data, ver = defaults(org.features or []), 0
    team = team_of(db, user_id)
    for key in (("org", org.id), ("team", team or ""), ("user", user_id)):
        p = rows.get(key)
        if p:
            data, ver = merge(data, p.data or {}), max(ver, p.ver)
    for f in tokens.FEATURES:
        if f not in (org.features or []):
            data["features"][f] = {"mode": "off"}
    return data, ver


def save(db: Session, org_id: str, scope: str, scope_id: str, data: dict, admin_id: str | None) -> Policy:
    """Stores one level. Every save gets a version above every earlier one in the organisation, so a PC always sees the
    change (even when an override is cleared)."""
    top = db.scalar(select(func.max(Policy.ver)).where(Policy.org_id == org_id)) or 0
    p = db.scalar(select(Policy).where(Policy.org_id == org_id, Policy.scope == scope, Policy.scope_id == scope_id))
    if p is None:
        p = Policy(org_id=org_id, scope=scope, scope_id=scope_id)
        db.add(p)
    p.data, p.ver, p.updated_by = clean(data), top + 1, admin_id
    from ..models import now

    p.updated_at = now()
    db.flush()
    return p


def sign(signer, org_id: str, user_id: str, device_id: str, data: dict, ver: int) -> str:
    doc = {"v": 1, "org": org_id, "uid": user_id, "dev": device_id, "ver": ver, "iat": int(time.time()),
           "features": data["features"], "settings": data["settings"]}
    body = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
    return f"{PREFIX}{tokens.b64e(body)}.{tokens.b64e(signer.sign(body))}"


def verify(text: str, key: bytes) -> dict:
    """Reference check (the app has the Rust twin): signature with `key`, then the JSON."""
    body, sig = tokens._split(text, PREFIX)
    tokens._check_sig(key, sig, body, "bad signature")
    return json.loads(body)

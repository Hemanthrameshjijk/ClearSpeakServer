"""Policies: what each agent may use and how the app behaves. Organisation default <- team <- person (the more specific
wins), never more than the plan's features. Signed as CLNPOL1 with the key that signs the PC's licenses, so the app can
check it and an edited settings file unlocks nothing."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import secrets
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
    # The app has always asked for its admin password before opening the full window; True keeps that.
    "settings_password": (True, bool, None),
    # "" = the app's built-in admin password; else PBKDF2 (see hash_app_password). Never shown on a page.
    "settings_password_hash": ("", str, None),
    "can_quit": (True, bool, None),
    "preshift": ("optional", str, ("off", "optional", "required")),
    "recording": ("never", str, ("never", "always", "agent")),
    "transcript_upload": (False, bool, None),
    # Hide card numbers, phone numbers, long ids and emails in transcripts ("[masked]"), on the PC and again here. Off:
    # transcripts keep them, so call insights can read a phone number (the recordings hold them anyway).
    "transcript_mask": (False, bool, None),
    "log_upload": (True, bool, None),
    "outbox_mb": (50, int, (5, 2000)),
    "recording_disk_mb": (2048, int, (100, 100000)),
    "update_ring": ("everyone", str, ("pilot", "everyone", "pinned")),
    "show_listen_notice": (True, bool, None),
    # on = forced on and locked, off = forced off and locked, agent = the agent's own switch.
    "transcription": ("agent", str, ("agent", "on", "off")),
    "call_recording": ("agent", str, ("agent", "on", "off")),
    # What a recorded call keeps, how calls are found, and how long call files stay on the PC (0 = the PC's setting).
    "record_sides": ("both", str, ("both", "agent", "caller")),
    "record_method": ("agent", str, ("agent", "screen", "voice", "api", "eyebeam")),
    "keep_days": (0, int, (0, 3650)),
    # The speaker (call audio) side: on / off locked, or the agent's own switch. Apps before 0.3.4 ignore these.
    "call_audio": ("agent", str, ("agent", "on", "off")),
    "speaker_noise": ("agent", str, ("agent", "on", "off")),
    "speaker_bvc": ("agent", str, ("agent", "on", "off")),
    "echo_cancel": ("agent", str, ("agent", "on", "off")),
    "speaker_studio": ("agent", str, ("agent", "on", "off")),
    "shock_guard": ("agent", str, ("agent", "on", "off")),
    "exposure_meter": ("agent", str, ("agent", "on", "off")),
    # The call form: filled on the PC (live during the call from patterns, all of it after the call). Apps before 0.3.5
    # ignore it.
    "call_form": ("agent", str, ("agent", "on", "off")),
    # The PC sends each call's filled form here (shown on the call's page). Off: forms stay on the PC.
    "form_upload": (False, bool, None),
}
SPEAKER_SETTINGS = ("call_audio", "speaker_noise", "speaker_bvc", "echo_cancel", "speaker_studio", "shock_guard", "exposure_meter")
SETTING_LABELS = {
    "settings_password": "App settings need the admin password",
    "settings_password_hash": "App's admin password",
    "can_quit": "Agent can quit ClearSpeak",
    "preshift": "Pre-shift voice check",
    "recording": "Send call recordings to this server",
    "transcript_upload": "Send transcripts to this server",
    "transcript_mask": "Hide card and phone numbers in transcripts",
    "log_upload": "Send app logs to this server",
    "outbox_mb": "Offline storage for events (MB)",
    "recording_disk_mb": "Offline storage for recordings (MB)",
    "update_ring": "Update ring",
    "show_listen_notice": "Show \"Supervisor listening\" to the agent",
    "transcription": "Live transcript on the PC",
    "call_recording": "Record calls on the PC",
    "record_sides": "What is recorded",
    "record_method": "How calls are found",
    "keep_days": "Days call files stay on the PC (0 = the PC's setting)",
    "call_audio": "Call audio (clean what the agent hears)",
    "speaker_noise": "Caller noise removal",
    "speaker_bvc": "Caller background voice removal",
    "echo_cancel": "Echo removal",
    "speaker_studio": "Caller studio voice",
    "shock_guard": "Loud-sound protection",
    "exposure_meter": "Listening exposure meter",
    "call_form": "Fill the call insights",
    "form_upload": "Send call insights to this server",
    "call_form_fields": "Call insights questions",
}
_LOCKED = {"agent": "Agent chooses", "on": "On, locked", "off": "Off, locked"}
# Words shown for the str choices (the stored value stays the short word the app reads).
VALUE_LABELS = {
    "recording": {"never": "No", "always": "Yes", "agent": "Yes, when the agent records"},
    "preshift": {"off": "Off", "optional": "Optional", "required": "Required before work"},
    # "pinned" (stored word kept): no ring updates; only a version the admin picks per PC on the Updates page.
    "update_ring": {"pilot": "Pilot", "everyone": "Everyone", "pinned": "Only what I pick"},
    "transcription": _LOCKED,
    "call_recording": _LOCKED,
    "record_sides": {"both": "Both sides", "agent": "Agent only", "caller": "Caller only"},
    "record_method": {"agent": "Agent chooses", "screen": "VICIdial screen", "voice": "Caller's voice", "api": "VICIdial API",
                      "eyebeam": "eyeBeam call"},
    **{k: _LOCKED for k in SPEAKER_SETTINGS},
    "call_form": _LOCKED,
}
SECRET_SETTINGS = ("settings_password_hash",)

# The call form's questions: kept in the policy's settings (so a team's form beats the organisation's, signed like the
# rest) but edited on the Call form page, not the Policies page. None at a level = the level above's; [] = the app's
# own form. Each: {"key", "label", "type", "options", "description"}.
FORM_FIELDS = "call_form_fields"
FORM_TYPES = {"text": "Text", "phone": "Phone number", "email": "Email", "zip": "ZIP code", "state": "US state",
              "choice": "One of a list", "multi": "Any of a list"}
FORM_MAX = 40
_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")
# The app's built-in form (cable / internet support), the starting point the page offers.
FORM_EXAMPLE = [
    {"key": "caller_name", "label": "Caller name", "type": "text", "options": [],
     "description": "Full name of the person calling, as they gave it (corrected spelling if they spelled it out)"},
    {"key": "account_holder_name", "label": "Account holder", "type": "text", "options": [],
     "description": "Name the account is under, only if said to be different from the caller; otherwise null"},
    {"key": "phone_number", "label": "Phone", "type": "phone", "options": [], "description": "Customer's contact or account phone number, digits only"},
    {"key": "email", "label": "Email", "type": "email", "options": [], "description": "Customer's email address"},
    {"key": "street_address", "label": "Street address", "type": "text", "options": [],
     "description": "Service address: house number and street only (no city/state/zip)"},
    {"key": "city", "label": "City", "type": "text", "options": [], "description": "City of the service address"},
    {"key": "state", "label": "State", "type": "state", "options": [], "description": "US state of the service address, 2-letter code"},
    {"key": "zip_code", "label": "ZIP", "type": "zip", "options": [], "description": "5-digit ZIP code of the service address"},
    {"key": "call_reason", "label": "Reason for the call", "type": "choice", "description": "Main reason for the call",
     "options": ["no_service_outage", "tv_problem", "internet_problem", "billing", "new_service_sales", "equipment_replacement",
                 "email_or_login", "other"]},
    {"key": "services", "label": "Services", "type": "multi", "options": ["internet", "tv", "phone", "email"],
     "description": "Which services the call is about"},
    {"key": "issue_summary", "label": "Summary", "type": "text", "options": [],
     "description": "One sentence: what the customer wanted and what the agent did"},
]
# A sales CRM's screen (customer, appointment, dispositions): "Start from the CRM form" on the Call form page.
FORM_CRM = [
    {"key": "first_name", "label": "First name", "type": "text", "options": [], "description": "Customer's first name"},
    {"key": "last_name", "label": "Last name", "type": "text", "options": [], "description": "Customer's last name"},
    {"key": "primary_phone", "label": "Primary phone", "type": "phone", "options": [], "description": "Customer's main contact phone number, digits only"},
    {"key": "alternate_phone", "label": "Alternate phone", "type": "phone", "options": [], "description": "A second phone number the customer gave, if any"},
    {"key": "address", "label": "Address", "type": "text", "options": [], "description": "Service address: house number, street and apartment (no city/state/zip)"},
    {"key": "city", "label": "City", "type": "text", "options": [], "description": "City of the service address"},
    {"key": "state", "label": "State", "type": "state", "options": [], "description": "US state of the service address, 2-letter code"},
    {"key": "zip", "label": "ZIP", "type": "zip", "options": [], "description": "5-digit ZIP code of the service address"},
    {"key": "email", "label": "Email", "type": "email", "options": [], "description": "Customer's email address"},
    {"key": "installation", "label": "Installation date/time", "type": "text", "options": [], "description": "Date and time of the installation appointment agreed in the call, if any"},
    {"key": "call_disposition", "label": "Call disposition", "type": "choice", "description": "How the call ended",
     "options": ["sale", "no_sale", "callback", "not_interested", "existing_customer_support", "transferred", "other"]},
    {"key": "sale_disposition", "label": "Sale disposition", "type": "choice", "description": "Whether a sale was made",
     "options": ["sold", "not_sold", "pending", "not_applicable"]},
    {"key": "package", "label": "Package", "type": "text", "options": [], "description": "The TV / internet package the customer chose or asked about"},
    {"key": "account_number", "label": "Account number", "type": "text", "options": [], "description": "Customer's account number, if said"},
    {"key": "notes", "label": "Notes", "type": "text", "options": [], "description": "Two or three sentences for the CRM: what the customer wanted, what was offered and agreed, next steps"},
]


def form_key(label: str, taken: set[str]) -> str:
    """A key for a new question, from its label ("Callback number" -> "callback_number"), not one of `taken`."""
    base = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:36] or "question"
    if not base[0].isalpha():
        base = "q_" + base[:34]
    key, n = base, 2
    while key in taken:
        key, n = f"{base}_{n}", n + 1
    return key


def clean_form(fields) -> list | None:
    """The questions as the app reads them, or None when they are not valid: at most FORM_MAX, each with a unique key
    (a-z, 0-9, _), a label, a known type, and options for the list types. Text is trimmed and capped."""
    if isinstance(fields, str):
        try:
            fields = json.loads(fields)
        except ValueError:
            return None
    if not isinstance(fields, list) or len(fields) > FORM_MAX:
        return None
    out, keys = [], set()
    for f in fields:
        if not isinstance(f, dict):
            return None
        key, label = str(f.get("key", "")).strip(), " ".join(str(f.get("label", "")).split())[:80]
        kind = str(f.get("type", "text"))
        if not _KEY_RE.fullmatch(key) or key in keys or not label or kind not in FORM_TYPES:
            return None
        opts = f.get("options") or []
        if not isinstance(opts, list):
            return None
        opts = list(dict.fromkeys(o for o in (" ".join(str(x).split())[:60] for x in opts) if o))[:30]
        if kind in ("choice", "multi") and not opts:
            return None
        if kind not in ("choice", "multi"):
            opts = []
        keys.add(key)
        out.append({"key": key, "label": label, "type": kind, "options": opts,
                    "description": " ".join(str(f.get("description", "")).split())[:300]})
    return out
PBKDF2_ROUNDS = 100000
_HASH_RE = re.compile(r"pbkdf2-sha256\$100000\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def hash_app_password(password: str, salt: bytes | None = None) -> str:
    """The app's admin password as the app checks it: pbkdf2-sha256$100000$<salt>$<hash> (base64url, no padding)."""
    salt = salt if salt is not None else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=32)
    return f"pbkdf2-sha256${PBKDF2_ROUNDS}${_b64(salt)}${_b64(dk)}"


def valid_app_password_hash(v: str) -> bool:
    return v == "" or bool(_HASH_RE.fullmatch(v))


def show_value(key: str, v) -> str:
    """A setting's value in words for the page (the password hash is never shown)."""
    if key == FORM_FIELDS:
        return f"{len(v)} question{'s' if len(v) != 1 else ''}" if v else "The app's built-in form"
    if key == "settings_password_hash":
        return "Custom password set" if v else "Built-in password"
    if isinstance(v, bool):
        return "Yes" if v else "No"
    return VALUE_LABELS.get(key, {}).get(v, str(v))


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
        if k == FORM_FIELDS:
            form = clean_form(v)
            if form is not None:
                out["settings"][k] = form
            continue
        if k not in SETTINGS:
            continue
        _, kind, allowed = SETTINGS[k]
        try:
            v = kind(v) if kind is not bool else (v if isinstance(v, bool) else str(v).lower() in ("1", "true", "on", "yes"))
        except (TypeError, ValueError):
            continue
        if kind is str and allowed and v not in allowed:
            continue
        if k == "settings_password_hash" and not valid_app_password_hash(v):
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


def touch(db: Session, org_id: str, user_ids, admin_id: str | None = None) -> int:
    """Gives these people a policy version above every earlier one without changing their rules. Needed when what applies
    to them changes without a save (moved to another team, their team removed): the app only takes a policy whose `ver`
    is higher than the one it has, and the version of the rules that now apply may be lower or the same."""
    ids = [u for u in dict.fromkeys(user_ids) if u]
    if not ids:
        return 0
    top = (db.scalar(select(func.max(Policy.ver)).where(Policy.org_id == org_id)) or 0) + 1
    from ..models import now

    for uid in ids:
        p = db.scalar(select(Policy).where(Policy.org_id == org_id, Policy.scope == "user", Policy.scope_id == uid))
        if p is None:
            p = Policy(org_id=org_id, scope="user", scope_id=uid, data={"features": {}, "settings": {}})
            db.add(p)
        p.ver, p.updated_by, p.updated_at = top, admin_id, now()
    db.flush()
    return top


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

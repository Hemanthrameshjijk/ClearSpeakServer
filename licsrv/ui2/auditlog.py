"""The audit log in words: filters for the Audit log page and a plain sentence for each entry ("Anitha D changed the rules
for Billing inbound"). Used by the /audit handler in licsrv/web.py, for the Cloud and for Admin Servers."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import and_, not_, or_, select

from ..models import AdminUser, AuditLog, Device, User

# Filter "All actions": name -> (label, action prefixes)
KINDS = {
    "signin": ("Sign-ins", ("login", "logout", "password_change")),
    "people": ("People and sign-ins", ("admin_", "staff_", "user_", "team_")),
    "listen": ("Listening and recordings", ("listen_", "recording_", "log_download")),
    "rules": ("Rules and settings", ("policy_", "org_", "command_")),
    "pcs": ("PCs and licences", ("license", "device_", "activation_code", "enroll_token", "agent_", "release_", "update_")),
    "server": ("Server and plan", ("server_", "deployment_", "payment_")),
    "calls": ("Calls", ("calls_", "server_fill_", "server_transcribe_", "command_fill_")),
}

# action -> (verb, category for the icon). The target's name follows the verb.
VERBS = {
    "login": ("signed in", "signin"), "login_failed": ("could not sign in (wrong password)", "signin"),
    "login_locked": ("was locked out after wrong passwords", "signin"), "logout": ("signed out", "signin"),
    "password_change": ("changed their password", "signin"),
    "admin_create": ("added the admin", "people"), "admin_password_reset": ("reset the password of", "people"),
    "admin_toggle": ("switched the sign-in of", "people"), "staff_add": ("added the sign-in", "people"),
    "staff_scope": ("changed the role or rights of", "people"), "staff_create": ("added ClearSpeak staff", "people"),
    "staff_password_reset": ("reset the password of", "people"), "staff_toggle": ("switched the sign-in of", "people"),
    "user_create": ("added the person", "people"), "user_deactivate": ("removed the person", "people"),
    "team_create": ("made the team", "people"), "team_delete": ("removed a team", "people"), "team_assign": ("moved", "people"),
    "listen_start": ("listened live to", "listen"), "listen_stop": ("stopped listening to", "listen"),
    "recording_play": ("played a recording of", "listen"), "recording_download": ("downloaded a recording of", "download"),
    "recording_hold": ("changed the deletion protection of a recording of", "listen"), "recording_delete": ("deleted a recording of", "delete"),
    "log_download": ("downloaded a PC log of", "download"),
    "policy_save": ("changed the rules for", "rules"), "org_agent_settings": ("changed the settings for agents' PCs", "rules"),
    "command_refresh_policy_all": ("sent the rules to every PC again", "rules"),
    "license_issue": ("issued a licence for", "pcs"), "license_revoke": ("revoked a licence of", "delete"),
    "license_download": ("downloaded a licence file of", "download"), "device_revoke": ("signed out the PC of", "out"),
    "activation_code_create": ("made an activation code for", "pcs"), "enroll_token_create": ("made the installer setting", "add"),
    "enroll_token_revoke": ("stopped the installer setting", "pcs"), "agent_enrol": ("enrolled for", "add"),
    "release_upload": ("uploaded a ClearSpeak release", "download"), "release_ring": ("set who gets a release", "download"),
    "update_choice": ("chose updates for PCs", "download"),
    "server_setup": ("set up this Admin Server", "server"), "server_activate": ("activated this Admin Server", "server"),
    "server_checkin": ("checked in with ClearSpeak Cloud", "server"), "server_offline_request": ("downloaded a renewal request", "server"),
    "server_offline_import": ("imported a renewal answer", "server"), "audit_export": ("exported the audit log", "download"),
    "server_fill_form": ("filled the call form on this server for a call of", "calls"),
    "server_transcribe_call": ("transcribed on this server a call of", "calls"),
    "command_fill_form": ("asked the PC to fill the call form for a call of", "calls"),
    "calls_export": ("exported the call list", "download"),
    "command_message": ("sent a message to", "pcs"), "command_collect_logs": ("asked for the PC logs of", "pcs"),
    "command_sign_out": ("signed out ClearSpeak on the PC of", "out"), "command_refresh_policy": ("sent the rules again to the PC of", "rules"),
    "call_form_save": ("changed the call form", "rules"),
}
_HIDE = {"data", "session", "call_id", "session_id", "org_id", "user_id", "scope", "ver", "how", "name"}  # long, internal or said already
# Detail values in words: key -> (one, many) with {n}; 0 is left out.
_COUNTS = {"asked": ("{n} question", "{n} questions"), "questions": ("{n} question", "{n} questions"), "rows": ("{n} call", "{n} calls"),
           "pcs": ("{n} PC", "{n} PCs"), "people": ("{n} person", "{n} people"), "revoked_licenses": ("{n} licence revoked", "{n} licences revoked")}
_LABELS = {"q": "search", "text": "message", "file": "file", "transcript_deleted": "transcript deleted too"}


def kind_filter(kind: str):
    """Rows of one category. The Calls actions start like the Rules and Server ones ("command_", "server_"): they are
    only in Calls."""
    cond = or_(*(AuditLog.action.startswith(p) for p in KINDS[kind][1]))
    if kind != "calls":
        cond = and_(cond, not_(or_(*(AuditLog.action.startswith(p) for p in KINDS["calls"][1]))))
    return cond


def search_filter(db, text: str, org_id: str | None):
    """Rows whose action, target, address, signed-in person or target person matches `text`."""
    like = f"%{text.strip()}%"
    admins = select(AdminUser.id).where(or_(AdminUser.name.ilike(like), AdminUser.email.ilike(like)))
    users = select(User.id).where(User.name.ilike(like))
    if org_id is not None:
        admins, users = admins.where(AdminUser.org_id == org_id), users.where(User.org_id == org_id)
    admin_ids, user_ids = list(db.scalars(admins)), list(db.scalars(users))
    dev_ids = list(db.scalars(select(Device.id).where(Device.user_id.in_(user_ids)))) if user_ids else []
    return or_(AuditLog.action.ilike(like), AuditLog.target_id.ilike(like), AuditLog.ip.ilike(like), AuditLog.admin_id.in_(admin_ids),
               AuditLog.target_id.in_(admin_ids + user_ids + dev_ids))


def _local(ts: datetime) -> datetime:
    return (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).astimezone()


def describe(db, rows: list[AuditLog]) -> list[dict]:
    """One dict per row: who, verb, target (names, not ids), a short detail line, the category, local time and day."""
    from ..agent2.models import AgentFile, Release, Team

    def ids(kind):
        return {r.target_id for r in rows if r.target_type == kind and r.target_id}

    admin_ids = {r.admin_id for r in rows if r.admin_id} | ids("admin")
    admins = {a.id: a.name or a.email for a in db.scalars(select(AdminUser).where(AdminUser.id.in_(admin_ids)))} if admin_ids else {}
    devs = {d.id: d.user_id for d in db.scalars(select(Device).where(Device.id.in_(ids("device"))))} if ids("device") else {}
    files = {f.id: f.user_id for f in db.scalars(select(AgentFile).where(AgentFile.id.in_(ids("agent_file"))))} if ids("agent_file") else {}
    team_ids = ids("team") | {str((r.detail or {}).get("scope_id", "")) for r in rows if r.action == "policy_save"} | \
        {str((r.detail or {}).get("team_id", "")) for r in rows if r.action == "team_assign"}
    teams = {t.id: t.name for t in db.scalars(select(Team).where(Team.id.in_(team_ids)))} if team_ids else {}
    user_ids = ids("user") | set(devs.values()) | set(files.values()) | \
        {str((r.detail or {}).get("scope_id", "")) for r in rows if r.action == "policy_save"} | \
        {str((r.detail or {}).get("user_id", "")) for r in rows if r.target_type in ("license", "activation_code")}
    users = {u.id: u.name for u in db.scalars(select(User).where(User.id.in_(user_ids)))} if user_ids else {}
    rels = {x.id: x.version for x in db.scalars(select(Release).where(Release.id.in_(ids("release"))))} if ids("release") else {}
    today = datetime.now().astimezone().date()
    out = []
    for r in rows:
        d = r.detail or {}
        verb, cat = VERBS.get(r.action, (r.action.replace("_", " "), "other"))
        tt, tid = r.target_type, r.target_id
        target = ""
        if tt == "user":
            target = users.get(tid, "a person")
        elif tt == "admin":
            target = admins.get(tid, "a sign-in")
        elif tt == "device":
            target = users.get(devs.get(tid, ""), "a PC")
        elif tt == "agent_file":
            target = users.get(files.get(tid, ""), "someone")
        elif tt == "team":
            target = teams.get(tid, tid if r.action == "team_create" else str(d.get("name", "")))
        elif tt == "release":
            target = rels.get(tid, "")
        elif tt == "enroll_token":
            target = str(d.get("name", ""))
        elif tt in ("license", "activation_code"):
            target = users.get(str(d.get("user_id", "")), "")
        if r.action == "policy_save":
            sc, sid = d.get("scope"), str(d.get("scope_id", ""))
            target = "the organisation" if sc == "org" else teams.get(sid) or users.get(sid) or sc or ""
        elif r.action == "admin_toggle" or r.action == "staff_toggle":
            verb = "switched on the sign-in of" if d.get("active") else "switched off the sign-in of"
        elif r.action == "team_assign":
            t = teams.get(str(d.get("team_id", "")))
            d = {"to": t or "no team"}
        if r.admin_id:
            who = admins.get(r.admin_id, "A removed sign-in")
        elif tt == "device":
            who, target = target if target != "a PC" else "A PC", ""
            verb = verb if r.action != "agent_enrol" else "enrolled a PC"
        else:
            who = "ClearSpeak"
        bits = []
        for k, v in d.items():
            if k in _HIDE or v in ("", None, [], {}) or k in ("scope_id",):
                continue
            if r.action == "enroll_token_create" and k == "max_uses" and not v:
                continue
            if k in _COUNTS:
                try:
                    n = int(v)
                except (TypeError, ValueError):
                    continue
                if n:
                    bits.append(_COUNTS[k][n != 1].format(n=n))
                continue
            if isinstance(v, (list, tuple)):
                v = ", ".join(teams.get(str(x), str(x)) for x in v)
            if v is True and k in _LABELS:
                bits.append(_LABELS[k])
                continue
            bits.append(f"{_LABELS.get(k, k.replace('_', ' '))}: {v}" if k not in _LABELS or v != "yes" else _LABELS[k])
        local = _local(r.ts)
        day = local.date()
        out.append({"row": r, "who": who, "verb": verb, "target": target, "detail": " · ".join(bits)[:240], "cat": cat,
                    "time": local.strftime("%H:%M"), "day": "Today" if day == today else ("Yesterday" if (today - day).days == 1 else local.strftime("%d %b %Y"))})
    return out

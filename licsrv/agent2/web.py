"""Admin Panel pages built on Agent API v2: Teams and roles, Policies, Downloads (enrol tokens), Live agents and commands,
Listen, Logs, Reports, Recordings and Updates. For an organisation's sign-ins (not ClearSpeak staff)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import shutil
import struct
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from sqlalchemy import func, select

from .. import service, tokens
from ..config import call_form_enabled, settings
from ..ui2 import common
from ..models import AdminUser, Device, Org, User
from . import api, history, policy as pol, problems, roles, wavmix
from .models import (AdminScope, AgentCommand, AgentEvent, AgentFile, AgentLive, EnrollToken, ListenSession, Policy, Release, Team, UpdatePin,
                     Transcript, UserTeam)


def hm(seconds: float) -> str:
    """Seconds as h:mm (talk time)."""
    m = int(round((seconds or 0) / 60))
    return f"{m // 60}:{m % 60:02d}"


def _aware(d):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def _csv(rows: list[list], name: str) -> Response:
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _day(text: str, default: datetime) -> datetime:
    """A From/To date: the start of that day in the site's time zone (not UTC), else `default`."""
    return common.parse_day(text, default)


def _period(days: int, from_date: str = "", to_date: str = "") -> tuple:
    """The days a report covers, in the site's time zone (common.period)."""
    return common.period(days, from_date, to_date)


# A call shorter than this is a misdial or a dropped line: left out of call counts, averages and lists unless asked for.
SHORT_CALL_S = 15
# "% change on the period before" is hidden when the period before had fewer calls than this (a swing on a tiny base).
MIN_BASE_CALLS = 5


def _secs(b: dict) -> float:
    try:
        return max(0.0, float((b or {}).get("duration_s") or 0))
    except (TypeError, ValueError):
        return 0.0


def short_call(b: dict) -> bool:
    """A call.summary body of a call under SHORT_CALL_S seconds."""
    return _secs(b) < SHORT_CALL_S


def change_pct(now: int, before: int) -> int | None:
    """% change on the period before, or None when the period before is too small for a % to mean anything."""
    return round(100 * (now - before) / before) if before >= MIN_BASE_CALLS else None


LOG_EVENTS_SHOWN = 2000  # the Logs page shows the newest this many; its CSV has them all
LOG_FILES_SHOWN = 500
# Events the server writes itself (a PC cannot send them), with a name for the Logs filter.
SERVER_EVENT_NAMES = {"status.problem": "PC problem started", "status.cleared": "PC problem fixed", "app.version": "ClearSpeak updated",
                      "update.failed": "Update failed"}


def event_types() -> list[tuple[str, str]]:
    """(type, label) for the Logs filter: what PCs send, then what the server writes; "other" = unknown types PCs sent."""
    out = [(t, t) for t in sorted(api.EVENT_TYPES)]
    out += [(t, f"{t} ({n})") for t, n in SERVER_EVENT_NAMES.items() if t not in api.EVENT_TYPES]
    return out + [("other.*", "other (unknown types)")]


def register(app: FastAPI, h) -> None:
    roles.install(app)
    h.templates.env.filters["ms_utc"] = lambda ms: datetime.fromtimestamp((ms or 0) / 1000, timezone.utc).strftime("%d %b %Y, %H:%M:%S")
    h.templates.env.filters["ms_local"] = lambda ms: common.local_ms(ms).strftime("%d %b %Y, %H:%M:%S")
    h.templates.env.filters["ms_local_hm"] = lambda ms: common.local_ms(ms).strftime("%H:%M")
    h.templates.env.filters["ends_in"] = common.ends_in
    h.templates.env.filters["hours_until"] = lambda d: ((_aware(d) - datetime.now(timezone.utc)).total_seconds() / 3600) if d else 1e9
    h.templates.env.filters["mmss"] = lambda s: f"{int(s or 0) // 60}:{int(s or 0) % 60:02d}"

    def org_session(request: Request, csrf: str | None = None, manage: bool = False):
        """(db, admin, csrf) for an organisation's sign-in, or a response to return."""
        s = h.need(request, csrf)
        if not s:
            return None, h.login_redirect()
        if (r := h.gate(s)) is not None:
            return None, r
        if s[1].org_id is None:
            h.deny(s[0], "These pages are for an organisation's admins. ClearSpeak staff: sign in as the organisation's admin.")
        if manage and not roles.can_manage(s[1]):
            h.deny(s[0], "Only the owner or an admin can do that.")
        return s, None

    def signing_problem() -> str:
        """On an Admin Server: why it cannot make licenses now (switched off, not activated, certificate ended), else ""."""
        p = getattr(app.state.keys, "problem", None)
        return p() if callable(p) else ""

    def names(db, org_id):
        return {u.id: u.name for u in db.scalars(select(User).where(User.org_id == org_id))}

    def teams_of(db, org_id):
        return db.scalars(select(Team).where(Team.org_id == org_id).order_by(Team.name)).all()

    def user_team_map(db, org_id):
        rows = db.execute(select(UserTeam.user_id, UserTeam.team_id).join(User, User.id == UserTeam.user_id).where(User.org_id == org_id))
        return {u: t for u, t in rows}

    # ---- teams and roles ----------------------------------------------------------------------------------------
    @app.get("/teams", response_class=HTMLResponse)
    def teams_page(request: Request, msg: str = "", error: str = "", open: str = "", invite: str = "", name: str = "", email: str = ""):
        """Admins and teams. `open` reopens a side panel after a form (put = Put agents in teams); `invite`, `name`,
        `email` reopen Invite admin with what was typed (from /team on an Admin Server)."""
        s, r = org_session(request, manage=True)
        if r:
            return r
        db, admin, _ = s
        org_id = admin.org_id
        people = db.scalars(select(User).where(User.org_id == org_id, User.active.is_(True)).order_by(User.name)).all()
        staff = db.scalars(select(AdminUser).where(AdminUser.org_id == org_id).order_by(AdminUser.role, AdminUser.email)).all()
        # Owner first, then admins, supervisors, auditors; switched-off sign-ins last.
        staff = sorted(staff, key=lambda a: (not a.active, roles.ROLES.index(a.role) if a.role in roles.ROLES else 9, (a.name or a.email).lower()))
        scopes = {a.id: roles.scope_of(db, a) for a in staff}
        member = user_team_map(db, org_id)
        counts = defaultdict(int)
        for t in member.values():
            counts[t] += 1
        own_rules = set(db.scalars(select(Policy.scope_id).where(Policy.org_id == org_id, Policy.scope == "team")))
        no_team = [p for p in people if p.id not in member]
        return h.page(request, "a2_teams.html", {"_s": s, "teams": teams_of(db, org_id), "people": sorted(people, key=lambda p: p.id in member),
                                                 "member": member, "staff": staff, "scopes": scopes, "counts": counts, "role_names": roles.ROLE_NAMES,
                                                 "rights": roles.RIGHTS, "own_rules": own_rules, "no_team": len(no_team), "open": open,
                                                 "invite": invite == "1", "fv": {"name": name, "email": email}, "msg": msg, "error": error})

    @app.post("/teams")
    def teams_add(request: Request, csrf: str = Form(""), name: str = Form(...)):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            name = " ".join(name.split())[:120]
            if not name or db.scalar(select(Team).where(Team.org_id == admin.org_id, Team.name == name)):
                return h.go("/teams", error="Enter a team name that is not used yet.")
            db.add(Team(org_id=admin.org_id, name=name))
            db.commit()
            h.audit(db, request, admin, "team_create", "team", name)
            return h.go("/teams", "Team added.")
        finally:
            db.close()

    @app.post("/teams/{team_id}/delete")
    def teams_delete(team_id: str, request: Request, csrf: str = Form("")):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            t = db.get(Team, team_id)
            if not t or t.org_id != admin.org_id:
                return h.go("/teams", error="No such team.")
            members, team_name = [], t.name
            for m in db.scalars(select(UserTeam).where(UserTeam.team_id == t.id)):
                members.append(m.user_id)
                db.delete(m)
            for p in db.scalars(select(Policy).where(Policy.scope == "team", Policy.scope_id == t.id)):
                db.delete(p)
            # Installer settings for this team now put new PCs in no team (not in a team that no longer exists),
            # and supervisors no longer list it among their teams.
            tokens_moved = 0
            for tok in db.scalars(select(EnrollToken).where(EnrollToken.org_id == admin.org_id, EnrollToken.team_id == t.id)):
                tok.team_id = None
                tokens_moved += 1
            for sc in db.scalars(select(AdminScope).join(AdminUser, AdminUser.id == AdminScope.admin_id).where(AdminUser.org_id == admin.org_id)):
                if t.id in (sc.team_ids or []):
                    sc.team_ids = [x for x in sc.team_ids if x != t.id]
            db.delete(t)
            db.flush()
            # Their rules change (no team rules now) but the version that applies may drop: give them a higher one.
            pol.touch(db, admin.org_id, members, admin.id)
            db.commit()
            h.audit(db, request, admin, "team_delete", "team", team_id, name=team_name, people=len(members))
            more = f" {tokens_moved} installer setting{'s' if tokens_moved != 1 else ''} for it now put new PCs in no team." if tokens_moved else ""
            return h.go("/teams", "Team removed. Its people are now in no team." + more)
        finally:
            db.close()

    @app.post("/teams/assign")
    def teams_assign(request: Request, csrf: str = Form(""), user_id: str = Form(...), team_id: str = Form(""), open: str = Form("")):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            user = db.get(User, user_id)
            team = db.get(Team, team_id) if team_id else None
            if not user or user.org_id != admin.org_id or (team_id and (not team or team.org_id != admin.org_id)):
                return h.go("/teams", error="No such person or team.")
            row = db.get(UserTeam, user.id)
            before = row.team_id if row else None
            if team is None and row:
                db.delete(row)
            elif team is not None:
                if row:
                    row.team_id = team.id
                else:
                    db.add(UserTeam(user_id=user.id, team_id=team.id))
            if before != (team.id if team else None):
                db.flush()
                # Other team rules apply now; the PC only takes a higher version, so give this person one.
                pol.touch(db, admin.org_id, [user.id], admin.id)
            db.commit()
            h.audit(db, request, admin, "team_assign", "user", user.id, team_id=team_id)
            return h.go("/teams", f"{user.name} moved.", open="put" if open == "put" else "")
        finally:
            db.close()

    @app.post("/teams/staff", response_class=HTMLResponse)
    def staff_add(request: Request, csrf: str = Form(""), name: str = Form(...), email: str = Form(...), role: str = Form("supervisor"),
                  team_ids: list[str] = Form(default=[]), rights: list[str] = Form(default=[])):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        if role not in ("admin", "supervisor", "auditor"):
            db.close()
            return h.go("/teams", error="Pick a role.")
        if role == "admin" and admin.role != "owner":
            db.close()
            return h.go("/teams", error="Only the owner can add admins.")
        try:
            org = db.get(Org, admin.org_id)
            a, temp = service.create_org_admin(db, org, name, email)
            a.role = role
            valid_teams = {t.id for t in teams_of(db, admin.org_id)}
            db.add(AdminScope(admin_id=a.id, team_ids=[t for t in team_ids if t in valid_teams], rights=[x for x in rights if x in roles.RIGHTS]))
            db.commit()
        except HTTPException as e:
            db.rollback()
            db.close()
            return h.go("/teams", error=str(e.detail))
        h.audit(db, request, admin, "staff_add", "admin", a.id, role=role)
        return h.page(request, "credentials.html", {"_s": s, "who": a, "org": org, "temp": temp, "back": "/teams", "login_url": settings.public_url + "/login"})

    @app.post("/teams/staff/{admin_id}")
    def staff_scope(admin_id: str, request: Request, csrf: str = Form(""), role: str = Form(""), team_ids: list[str] = Form(default=[]),
                    rights: list[str] = Form(default=[])):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            a = db.get(AdminUser, admin_id)
            if not a or a.org_id != admin.org_id or a.role == "owner":
                return h.go("/teams", error="That sign-in cannot be changed here.")
            if a.id == admin.id:
                return h.go("/teams", error="You cannot change your own role or rights. Ask the owner.")
            if a.role == "admin" and admin.role != "owner":
                return h.go("/teams", error="Only the owner can change an admin's sign-in.")
            if role == "admin" and admin.role != "owner":
                return h.go("/teams", error="Only the owner can make someone an admin.")
            if role in ("admin", "supervisor", "auditor"):
                a.role = role
            sc = db.get(AdminScope, a.id) or AdminScope(admin_id=a.id)
            valid_teams = {t.id for t in teams_of(db, admin.org_id)}
            sc.team_ids = [t for t in team_ids if t in valid_teams]
            sc.rights = [x for x in rights if x in roles.RIGHTS]
            db.merge(sc)
            db.commit()
            h.audit(db, request, admin, "staff_scope", "admin", a.id, role=a.role, teams=sc.team_ids, rights=sc.rights)
            return h.go("/teams", "Saved.")
        finally:
            db.close()

    # ---- policies -------------------------------------------------------------------------------------------------
    @app.get("/policies", response_class=HTMLResponse)
    def policies_page(request: Request, scope: str = "org", id: str = "", preview: str = "", msg: str = "", error: str = ""):
        s, r = org_session(request, manage=True)
        if r:
            return r
        db, admin, _ = s
        org = db.get(Org, admin.org_id)
        if scope not in ("org", "team", "user"):
            scope = "org"
        sid = org.id if scope == "org" else id
        row = db.scalar(select(Policy).where(Policy.org_id == org.id, Policy.scope == scope, Policy.scope_id == sid)) if sid else None
        level = (row.data if row else {}) or {"features": {}, "settings": {}}
        # What applies above this level (shown as "inherit" in the form).
        above = pol.defaults(org.features or [])
        if scope != "org":
            o = db.scalar(select(Policy).where(Policy.org_id == org.id, Policy.scope == "org", Policy.scope_id == org.id))
            above = pol.merge(above, o.data if o else {})
        if scope == "user" and sid:
            t = pol.team_of(db, sid)
            tp = db.scalar(select(Policy).where(Policy.org_id == org.id, Policy.scope == "team", Policy.scope_id == t)) if t else None
            above = pol.merge(above, tp.data if tp else {})
        people = db.scalars(select(User).where(User.org_id == org.id, User.active.is_(True)).order_by(User.name)).all()
        member = user_team_map(db, org.id)
        if scope == "org":
            affected = len(people)
        elif scope == "team":
            affected = sum(1 for p in people if member.get(p.id) == sid)
        else:
            affected = 1 if sid else 0
        prev = None
        if preview:
            data, ver = pol.effective(db, org, preview)
            prev = {"user": next((p for p in people if p.id == preview), None), "data": data, "ver": ver}
        teams = teams_of(db, org.id)
        team_counts = defaultdict(int)
        for p in people:
            if member.get(p.id):
                team_counts[member[p.id]] += 1
        tname = {t.id: t.name for t in teams}
        if scope == "org":
            scope_name, above_name = "Whole organisation", "Default"
        elif scope == "team":
            scope_name, above_name = tname.get(sid, ""), "Organisation"
        else:
            scope_name = next((p.name for p in people if p.id == sid), "")
            above_name = tname.get(member.get(sid, ""), "") or "Organisation"
        return h.page(request, "a2_policies.html", {"_s": s, "scope": scope, "sid": sid, "level": level, "above": above, "teams": teams,
                                                    "people": people, "features": tokens.FEATURES, "plan": org.features or [], "settings_spec": pol.SETTINGS,
                                                    "labels": pol.SETTING_LABELS, "value_labels": pol.VALUE_LABELS, "show": pol.show_value,
                                                    "affected": affected, "prev": prev, "msg": msg, "error": error, "team_counts": team_counts,
                                                    "scope_name": scope_name, "above_name": above_name})

    @app.post("/policies")
    async def policies_save(request: Request):
        form = await request.form()
        s, r = org_session(request, str(form.get("csrf", "")), manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            scope = str(form.get("scope", "org"))
            sid = admin.org_id if scope == "org" else str(form.get("sid", ""))
            if scope == "team" and not ((t := db.get(Team, sid)) and t.org_id == admin.org_id):
                return h.go("/policies", error="Pick a team.")
            if scope == "user" and not ((u := db.get(User, sid)) and u.org_id == admin.org_id):
                return h.go("/policies", error="Pick a person.")
            data: dict = {"features": {}, "settings": {}}
            for f in tokens.FEATURES:
                mode = str(form.get(f"f_{f}", "inherit"))
                if mode in pol.MODES:
                    data["features"][f] = {"mode": mode, "default": form.get(f"d_{f}") == "on"}
            for k, (_, kind, _) in pol.SETTINGS.items():
                if k in pol.SECRET_SETTINGS:
                    continue
                v = form.get(f"s_{k}", "inherit")
                if v != "inherit" and v != "":
                    data["settings"][k] = v
            # The app's admin password: never shown; blank keeps what this level has now.
            password = str(form.get("app_password", ""))
            if form.get("app_password_builtin") == "on":
                data["settings"]["settings_password_hash"] = ""
            elif password:
                if not 8 <= len(password) <= 200:
                    return h.go("/policies", error="The app's admin password needs 8 to 200 characters. Nothing was saved.",
                                scope=scope if scope != "org" else "", id=sid if scope != "org" else "")
                data["settings"]["settings_password_hash"] = pol.hash_app_password(password)
            else:
                old = db.scalar(select(Policy).where(Policy.org_id == admin.org_id, Policy.scope == scope, Policy.scope_id == sid))
                if old and "settings_password_hash" in ((old.data or {}).get("settings") or {}):
                    data["settings"]["settings_password_hash"] = old.data["settings"]["settings_password_hash"]
            # The call form's questions are edited on their own page: this form keeps them as they are.
            old = db.scalar(select(Policy).where(Policy.org_id == admin.org_id, Policy.scope == scope, Policy.scope_id == sid))
            if old and pol.FORM_FIELDS in ((old.data or {}).get("settings") or {}):
                data["settings"][pol.FORM_FIELDS] = old.data["settings"][pol.FORM_FIELDS]
            p = pol.save(db, admin.org_id, scope, sid, data, admin.id)
            db.commit()
            logged = {**p.data, "settings": {k: (pol.show_value(k, v) if k in pol.SECRET_SETTINGS else v) for k, v in p.data["settings"].items()}}
            h.audit(db, request, admin, "policy_save", "policy", p.id, scope=scope, scope_id=sid, ver=p.ver, data=logged)
            back = "/policies" + (f"?scope={scope}&id={sid}" if scope != "org" else "")
            return h.go(back.split("?")[0], "Saved. PCs pick this up within about 15 seconds while ClearSpeak is running.", scope=scope if scope != "org" else "", id=sid if scope != "org" else "")
        finally:
            db.close()

    @app.post("/policies/refresh")
    def policies_refresh(request: Request, csrf: str = Form("")):
        """Asks every PC of the organisation to fetch its rules now (they also do so by themselves on the next heartbeat)."""
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            n = 0
            for d in db.scalars(select(Device).where(Device.org_id == admin.org_id, Device.status == "active")):
                api.queue_command(db, d, "refresh_policy", {}, admin, hours=1)
                n += 1
            db.commit()
            h.audit(db, request, admin, "command_refresh_policy_all", "org", admin.org_id, pcs=n)
            return h.go("/policies", f"Asked {n} PC{'s' if n != 1 else ''} to fetch their rules now. Online PCs do it within about 15 seconds.")
        finally:
            db.close()

    # ---- call form (the questions the PCs fill from each call) ------------------------------------------------------
    def _form_level(db, org_id: str, scope: str, sid: str):
        row = db.scalar(select(Policy).where(Policy.org_id == org_id, Policy.scope == scope, Policy.scope_id == sid))
        return row, ((row.data or {}) if row else {"features": {}, "settings": {}})

    @app.get("/call-form", response_class=HTMLResponse)
    def call_form_page(request: Request, scope: str = "org", id: str = "", msg: str = "", error: str = ""):
        s, r = org_session(request, manage=True)
        if r:
            return r
        db, admin, _ = s
        if not call_form_enabled(admin.org_id):
            h.deny(db, "Call insights are not available for this organisation.")
        org = db.get(Org, admin.org_id)
        teams = teams_of(db, org.id)
        if scope != "team" or not any(t.id == id for t in teams):
            scope, id = "org", ""
        sid = org.id if scope == "org" else id
        _, level = _form_level(db, org.id, scope, sid)
        own = (level.get("settings") or {}).get(pol.FORM_FIELDS)
        _, org_level = _form_level(db, org.id, "org", org.id)
        org_form = (org_level.get("settings") or {}).get(pol.FORM_FIELDS)
        # What the people at this level get without a form of their own here.
        above = org_form if scope == "team" else None
        shown = own if own is not None else (above if above is not None else pol.FORM_EXAMPLE)
        people = db.scalars(select(User).where(User.org_id == org.id, User.active.is_(True))).all()
        member = user_team_map(db, org.id)
        team_counts = defaultdict(int)
        for p in people:
            if member.get(p.id):
                team_counts[member[p.id]] += 1
        affected = len(people) if scope == "org" else team_counts[sid]
        mode = ((level.get("settings") or {}).get("call_form")) or "inherit"
        return h.page(request, "a2_call_form.html", {
            "_s": s, "scope": scope, "sid": sid, "teams": teams, "team_counts": team_counts, "people": people, "affected": affected,
            "fields": shown, "own": own is not None, "org_has": org_form is not None, "types": pol.FORM_TYPES, "max": pol.FORM_MAX, "crm": pol.FORM_CRM,
            "scope_name": "Whole organisation" if scope == "org" else next((t.name for t in teams if t.id == sid), ""),
            "mode": mode, "msg": msg, "error": error})

    @app.post("/call-form")
    async def call_form_save(request: Request):
        form = await request.form()
        s, r = org_session(request, str(form.get("csrf", "")), manage=True)
        if r:
            return r
        db, admin, _ = s
        if not call_form_enabled(admin.org_id):
            h.deny(db, "Call insights are not available for this organisation.")
        try:
            scope = "team" if form.get("scope") == "team" else "org"
            sid = admin.org_id if scope == "org" else str(form.get("sid", ""))
            back = {"scope": "team", "id": sid} if scope == "team" else {}
            if scope == "team" and not ((t := db.get(Team, sid)) and t.org_id == admin.org_id):
                return h.go("/call-form", error="Pick a team.")
            row, level = _form_level(db, admin.org_id, scope, sid)
            data = {"features": dict(level.get("features") or {}), "settings": dict(level.get("settings") or {})}
            action = str(form.get("action", "save"))
            if action == "inherit":
                data["settings"].pop(pol.FORM_FIELDS, None)
                done = "This team now uses the organisation's form." if scope == "team" else "The PCs now use the app's built-in form."
            else:
                labels, types = form.getlist("label"), form.getlist("type")
                keys, opts, descs = form.getlist("key"), form.getlist("options"), form.getlist("description")
                fields, taken = [], set()
                for i, label in enumerate(labels):
                    label = " ".join(str(label).split())
                    if not label:
                        continue  # an empty row (or a removed one) is not a question
                    kind = str(types[i]) if i < len(types) else "text"
                    key = str(keys[i]).strip() if i < len(keys) else ""
                    if not key or key in taken:
                        key = pol.form_key(label, taken | {str(k) for k in keys})
                    taken.add(key)
                    options = [o for o in (x.strip() for x in str(opts[i] if i < len(opts) else "").replace("\n", ",").split(",")) if o]
                    fields.append({"key": key, "label": label, "type": kind, "options": options,
                                   "description": str(descs[i]) if i < len(descs) else ""})
                cleaned = pol.clean_form(fields)
                if cleaned is None:
                    bad = next((f["label"] for f in fields if f["type"] in ("choice", "multi") and not f["options"]), None)
                    why = (f'"{bad}" needs its list of answers (comma-separated).' if bad else
                           f"At most {pol.FORM_MAX} questions." if len(fields) > pol.FORM_MAX else "Check the questions.")
                    return h.go("/call-form", error=why + " Nothing was saved.", **back)
                if not cleaned:
                    return h.go("/call-form", error="Add at least one question, or use the button that goes back to the default form.", **back)
                data["settings"][pol.FORM_FIELDS] = cleaned
                done = f"Saved {len(cleaned)} question{'s' if len(cleaned) != 1 else ''}."
            mode = str(form.get("mode", ""))
            if mode in ("agent", "on", "off"):
                data["settings"]["call_form"] = mode
            elif mode == "inherit":
                data["settings"].pop("call_form", None)
            p = pol.save(db, admin.org_id, scope, sid, data, admin.id)
            db.commit()
            h.audit(db, request, admin, "call_form_save", "policy", p.id, scope=scope, scope_id=sid, ver=p.ver,
                    questions=len((p.data.get("settings") or {}).get(pol.FORM_FIELDS) or []), how=action)
            return h.go("/call-form", done + " PCs pick it up within about 15 seconds while ClearSpeak is running.", **back)
        finally:
            db.close()

    # ---- downloads (enrol tokens) ----------------------------------------------------------------------------------
    @app.get("/downloads", response_class=HTMLResponse)
    def downloads_page(request: Request, msg: str = "", error: str = ""):
        s, r = org_session(request, manage=True)
        if r:
            return r
        db, admin, _ = s
        org = db.get(Org, admin.org_id)
        rows = db.scalars(select(EnrollToken).where(EnrollToken.org_id == admin.org_id).order_by(EnrollToken.created_at.desc())).all()
        error = error or signing_problem()
        return h.page(request, "a2_downloads.html", {"_s": s, "rows": rows, "teams": {t.id: t.name for t in teams_of(db, admin.org_id)},
                                                     "team_list": teams_of(db, admin.org_id), "features": org.features or [], "server_url": settings.public_url,
                                                     "releases": db.scalars(select(Release).where(Release.org_id == admin.org_id, Release.ring != "off")
                                                                            .order_by(Release.created_at.desc())).all(),
                                                     "msg": msg, "error": error, "made": None})

    @app.post("/downloads", response_class=HTMLResponse)
    def downloads_make(request: Request, csrf: str = Form(""), name: str = Form(...), days: int = Form(90), team_id: str = Form(""),
                       max_uses: int = Form(0), valid_days: int = Form(0), features: list[str] = Form(default=[])):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        if problem := signing_problem():
            db.close()
            return h.go("/downloads", error=problem)
        org = db.get(Org, admin.org_id)
        feats = sorted(set(features) & set(org.features or []))
        if not feats or not name.strip() or not (settings.min_days <= days <= settings.max_days) or max_uses < 0 or not 0 <= valid_days <= 3650:
            db.close()
            return h.go("/downloads", error="Enter a name, at least one feature and a valid license length.")
        if team_id and not ((t := db.get(Team, team_id)) and t.org_id == org.id):
            team_id = ""
        text = api.new_token()
        row = EnrollToken(org_id=org.id, name=" ".join(name.split())[:120], token_hash=api.hash_token(text), features=feats, days=days,
                          team_id=team_id or None, max_uses=max_uses, created_by=admin.id,
                          expires_at=datetime.now(timezone.utc) + timedelta(days=valid_days) if valid_days else None)
        db.add(row)
        db.commit()
        h.audit(db, request, admin, "enroll_token_create", "enroll_token", row.id, name=row.name, max_uses=max_uses)
        cfg = json.dumps({"server_url": settings.public_url, "enroll_token": text}, indent=2)
        rows = db.scalars(select(EnrollToken).where(EnrollToken.org_id == org.id).order_by(EnrollToken.created_at.desc())).all()
        return h.page(request, "a2_downloads.html", {"_s": s, "rows": rows, "teams": {t.id: t.name for t in teams_of(db, org.id)}, "team_list": teams_of(db, org.id),
                                                     "features": org.features or [], "server_url": settings.public_url, "releases": [],
                                                     "msg": "", "error": "", "made": {"token": text, "config": cfg, "row": row}})

    @app.post("/downloads/{token_id}/revoke")
    def downloads_revoke(token_id: str, request: Request, csrf: str = Form("")):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            t = db.get(EnrollToken, token_id)
            if not t or t.org_id != admin.org_id:
                return h.go("/downloads", error="No such installer setting.")
            t.revoked = True
            db.commit()
            h.audit(db, request, admin, "enroll_token_revoke", "enroll_token", t.id)
            return h.go("/downloads", "Installation access disabled. PCs that are already set up keep working; new installs with this setting are refused.")
        finally:
            db.close()

    # ---- live agents and commands ------------------------------------------------------------------------------------
    def live_rows(db, admin):
        allowed = set(roles.users_in_scope(db, admin))
        nm = names(db, admin.org_id)
        member = user_team_map(db, admin.org_id)
        tn = {t.id: t.name for t in teams_of(db, admin.org_id)}
        lives = {lv.device_id: lv for lv in db.scalars(select(AgentLive).where(AgentLive.org_id == admin.org_id))}
        now = datetime.now(timezone.utc)
        out = []
        for d in db.scalars(select(Device).where(Device.org_id == admin.org_id, Device.status == "active")):
            if d.user_id not in allowed:
                continue
            lv = lives.get(d.id)
            st = (lv.state if lv else {}) or {}
            online = api.is_online(lv)
            if not online:
                colour, label, state = "grey", "Offline", "offline"
            elif st.get("state") == "error":
                colour, label, state = "red", "Error", "attention"
            elif st.get("in_call"):
                colour, label, state = "green", "In a call", "call"
            elif st.get("state") == "attention":
                colour, label, state = "amber", "Check", "attention"
            else:
                colour, label, state = "blue", "Online", "online"
            fmap = {k: bool(v) for k, v in st["features"].items()} if isinstance(st.get("features"), dict) else {}
            feats = [f for f, on in fmap.items() if on]
            last = _aware(lv.last_at) if lv else _aware(d.last_seen_at)
            out.append({"id": d.id, "uid": d.user_id, "person": nm.get(d.user_id, "?"), "team_id": member.get(d.user_id, ""),
                        "team": tn.get(member.get(d.user_id, ""), ""), "colour": colour, "label": label, "state": state,
                        "online": online, "in_call": bool(st.get("in_call")) and online, "call_app": st.get("call_app", ""), "features": feats,
                        "feat_map": fmap, "voice": st.get("accent_voice", ""), "version": st.get("app_version") or d.app_version,
                        "speaker": problems.speaker_now(st), "health": problems.health_now(st) if online else None,
                        "spec": problems.spec_now(st),
                        "problem": str(st.get("problem") or "")[:600] if colour in ("red", "amber") else "", "code": d.device_code[:9],
                        "last": last, "ago": int((now - last).total_seconds()) if last else None, "ip": lv.ip if lv else d.last_ip})
        order = {"red": 0, "amber": 1, "green": 2, "blue": 3, "grey": 4}
        return sorted(out, key=lambda x: (order[x["colour"]], x["person"]))

    @app.get("/live", response_class=HTMLResponse)
    def live_page(request: Request, fragment: int = 0, msg: str = "", error: str = "", pc: str = ""):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "auditor":
            h.deny(db, "Auditors cannot open Live agents.")
        rows = live_rows(db, admin)
        counts = {k: sum(1 for x in rows if x["colour"] == k) for k in ("green", "blue", "amber", "red", "grey")}
        tabs = {k: sum(1 for x in rows if x["state"] == k) for k in ("call", "online", "attention", "offline")}
        scope = roles.team_filter(db, admin)
        teams = [t for t in teams_of(db, admin.org_id) if scope is None or t.id in scope]
        selected = pc if any(x["id"] == pc for x in rows) else (rows[0]["id"] if rows else "")
        ctx = {"_s": s, "rows": rows, "counts": counts, "tabs": tabs, "teams": teams, "no_team": any(not x["team_id"] for x in rows),
               "selected": selected, "can_manage": roles.can_manage(admin), "can_listen": "listen" in roles.rights(db, admin),
               "msg": msg, "error": error, "fragment": bool(fragment)}
        return h.page(request, "a2_live.html", ctx)

    @app.get("/pcs", response_class=HTMLResponse)
    def pcs_page(request: Request, export: int = 0):
        """Every agent PC in the admin's teams: its hardware and Windows, whether it meets the minimum, and how busy
        it is now. Worst first: below the minimum, then not reported, then the rest."""
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "auditor":
            h.deny(db, "Auditors cannot open PC specs.")
        rows = live_rows(db, admin)
        db.close()
        rank = {"bad": 0, None: 1, "ok": 2, "good": 3}
        rows.sort(key=lambda x: (rank[x["spec"]["level"] if x["spec"] else None], x["person"]))
        counts = {k: sum(1 for x in rows if x["spec"] and x["spec"]["level"] == k) for k in ("bad", "ok", "good")}
        counts["unknown"] = sum(1 for x in rows if not x["spec"])
        counts["busy"] = sum(1 for x in rows if x["health"] and x["health"]["level"] != "ok")
        if export:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["agent", "team", "pc", "meets minimum", "why not", "cpu", "threads", "ghz", "memory gb", "windows", "maker",
                        "model", "graphics", "disk free gb", "disk total gb", "cpu now %", "memory now %", "version"])
            for x in rows:
                sp, hl = x["spec"] or {}, x["health"] or {}
                w.writerow([x["person"], x["team"], x["code"], {"bad": "no", "ok": "yes", "good": "yes"}.get(sp.get("level"), "not reported"),
                            "; ".join(sp.get("below", [])), sp.get("cpu", ""), sp.get("threads", ""), sp.get("ghz", ""), sp.get("ram_gb", ""),
                            sp.get("os", ""), sp.get("maker", ""), sp.get("model", ""), sp.get("gpu", ""), sp.get("disk_free_gb", ""),
                            sp.get("disk_total_gb", ""), round(hl["cpu"]) if hl else "", hl.get("ram", "") if hl else "", x["version"] or ""])
            return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="clearspeak-pc-specs.csv"'})
        mins = {"threads": problems.MIN_THREADS, "ram": problems.MIN_RAM_GB, "ghz": problems.MIN_GHZ}
        return h.page(request, "a2_pcs.html", {"_s": s, "rows": rows, "counts": counts, "mins": mins})

    def device_in_scope(db, admin, device_id) -> Device:
        d = db.get(Device, device_id)
        if not d or d.org_id != admin.org_id or d.user_id not in set(roles.users_in_scope(db, admin)):
            h.deny(db, "That PC is not one of yours.")
        return d

    @app.post("/live/{device_id}/command")
    def live_command(device_id: str, request: Request, csrf: str = Form(""), type: str = Form(...), text: str = Form("")):
        s, r = org_session(request, csrf)
        if r:
            return r
        db, admin, _ = s
        try:
            d = device_in_scope(db, admin, device_id)
            if type not in ("message", "collect_logs", "sign_out", "refresh_policy"):
                return h.go("/live", error="Unknown action.", pc=d.id)
            if type in ("sign_out", "collect_logs") and not roles.can_manage(admin):
                return h.go("/live", error="Only the owner or an admin can do that.", pc=d.id)
            args = {"text": " ".join(text.split())[:500]} if type == "message" else {}
            if type == "message" and not args["text"]:
                return h.go("/live", error="Type a message.", pc=d.id)
            api.queue_command(db, d, type, args, admin)
            db.commit()
            h.audit(db, request, admin, f"command_{type}", "device", d.id, **args)
            return h.go("/live", "Sent. The PC gets it within about 15 seconds if it is online, or when it comes online.", pc=d.id)
        finally:
            db.close()

    @app.post("/live/{device_id}/listen")
    def live_listen(device_id: str, request: Request, csrf: str = Form("")):
        s, r = org_session(request, csrf)
        if r:
            return r
        db, admin, _ = s
        try:
            d = device_in_scope(db, admin, device_id)
            if "listen" not in roles.rights(db, admin):
                return h.go("/live", error="You do not have the right to listen to calls.", pc=d.id)
            sess = ListenSession(org_id=d.org_id, device_id=d.id, created_by=admin.id)
            db.add(sess)
            db.flush()
            api.queue_command(db, d, "listen.start", {"session": sess.id}, admin, hours=1)
            db.commit()
            h.audit(db, request, admin, "listen_start", "device", d.id, session=sess.id)
            return h.go(f"/listen/{sess.id}")
        finally:
            db.close()

    def listen_session(db, admin, sid) -> ListenSession:
        sess = db.get(ListenSession, sid)
        if not sess or sess.org_id != admin.org_id or (sess.created_by != admin.id and admin.role != "owner"):
            h.deny(db, "No such listening session.")
        return sess

    @app.get("/listen/{sid}", response_class=HTMLResponse)
    def listen_page(sid: str, request: Request):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        sess = listen_session(db, admin, sid)
        d = db.get(Device, sess.device_id)
        return h.page(request, "a2_listen.html", {"_s": s, "sess": sess, "person": names(db, admin.org_id).get(d.user_id, "?")})

    @app.get("/listen/{sid}/audio")
    def listen_audio(sid: str, request: Request, after: int = 0):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        try:
            sess = listen_session(db, admin, sid)
            ended = sess.ended_at is not None
            seq, data = api.LISTEN.after(sid, after)
            status = "" if data else listen_status(db, sess, sid)
        finally:
            db.close()
        if status.startswith("ended:"):
            ended = True
        return Response(data, media_type="application/octet-stream",
                        headers={"X-Seq": str(seq), "X-Ended": "1" if ended else "0", "X-Status": quote(status.removeprefix("ended:"))})

    def listen_status(db, sess: ListenSession, sid: str) -> str:
        """Why no sound is coming, in words for the listening page ("ended:" in front when it will not come)."""
        why = api.LISTEN.ended(sid)
        if why:
            return f"ended:The PC stopped sending: {why}."
        cmd = next((c for c in db.scalars(select(AgentCommand).where(AgentCommand.device_id == sess.device_id, AgentCommand.type == "listen.start",
                                                                      AgentCommand.created_at >= sess.created_at - timedelta(seconds=5)))
                    if (c.args or {}).get("session") == sid), None)
        if cmd is None or cmd.delivered_at is None:
            lv = db.get(AgentLive, sess.device_id)
            if not api.is_online(lv):
                return "The PC is offline. Listening starts when it comes online (within an hour)."
            return f"Waiting for the PC to pick up the request (it checks in every {api.heartbeat_seconds()} seconds)..."
        if cmd.done_at is not None and cmd.ok is False:
            detail = (cmd.detail or "").strip()
            if detail == "not in a call":
                return "ended:The PC did not start: the agent is not on a call right now (no call app has the line open). Try again during a call."
            return f"ended:The PC did not start: {detail or 'no reason sent'}."
        return "The PC is starting... (no sound yet: nobody is speaking, or the call has not started)"


    @app.post("/listen/{sid}/stop")
    def listen_stop(sid: str, request: Request, csrf: str = Form("")):
        s, r = org_session(request, csrf)
        if r:
            return r
        db, admin, _ = s
        try:
            sess = listen_session(db, admin, sid)
            if sess.ended_at is None:
                sess.ended_at = datetime.now(timezone.utc)
                d = db.get(Device, sess.device_id)
                api.queue_command(db, d, "listen.stop", {"session": sid}, admin, hours=1)
                db.commit()
                h.audit(db, request, admin, "listen_stop", "device", d.id, session=sid)
            api.LISTEN.drop(sid)
            return h.go("/live", "Stopped listening.")
        finally:
            db.close()

    # ---- logs -------------------------------------------------------------------------------------------------------
    @app.get("/logs", response_class=HTMLResponse)
    def logs_page(request: Request, tab: str = "events", type: str = "", user: str = "", since: str = "", until: str = "", export: int = 0):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "supervisor":
            h.deny(db, "Supervisors use Reports.")
        today = common.local_now().date()
        start = _day(since, common.midnight(today - timedelta(days=7)))
        end = common.midnight((_day(until, common.midnight(today)).date()) + timedelta(days=1))
        nm = names(db, admin.org_id)
        matched = 0
        if tab == "files":
            q = select(AgentFile).where(AgentFile.org_id == admin.org_id, AgentFile.kind == "log", AgentFile.created_at >= start.astimezone(timezone.utc),
                                        AgentFile.created_at < end.astimezone(timezone.utc))
            if user:
                q = q.where(AgentFile.user_id == user)
            matched = db.scalar(select(func.count()).select_from(q.subquery())) or 0
            rows = db.scalars(q.order_by(AgentFile.created_at.desc()).limit(LOG_FILES_SHOWN)).all()
            events = []
        else:
            q = select(AgentEvent).where(AgentEvent.org_id == admin.org_id, AgentEvent.ts >= int(start.timestamp() * 1000),
                                         AgentEvent.ts < int(end.timestamp() * 1000))
            if tab == "quality":  # System Quality: only each call's summary and quality events
                q = q.where(AgentEvent.type.in_(["call.summary", "call.quality"]))
            elif type == "other.*":
                q = q.where(AgentEvent.type.like("other.%"))
            elif type:
                q = q.where(AgentEvent.type == type)
            if user:
                q = q.where(AgentEvent.user_id == user)
            rows = []
            if export:  # the whole period, every event (the page shows only the newest LOG_EVENTS_SHOWN)
                zone = common.tz_label()
                all_events = db.scalars(q.order_by(AgentEvent.ts.desc()).execution_options(yield_per=1000))

                def lines():
                    try:
                        buf = io.StringIO()
                        w = csv.writer(buf)
                        w.writerow([f"time ({zone})", "person", "type", "what", "seq", "details"])
                        for i, e in enumerate(all_events):
                            w.writerow([common.local_ms(e.ts).strftime("%Y-%m-%d %H:%M:%S"), nm.get(e.user_id, "?"), e.type, event_title(e),
                                        e.seq, json.dumps(e.body, ensure_ascii=False)])
                            if i % 500 == 0:
                                yield buf.getvalue()
                                buf.seek(0)
                                buf.truncate()
                        yield buf.getvalue()
                    finally:  # also when the download is cancelled
                        db.close()

                return StreamingResponse(lines(), media_type="text/csv",
                                         headers={"Content-Disposition": 'attachment; filename="clearspeak-events.csv"'})
            matched = db.scalar(select(func.count()).select_from(q.subquery())) or 0
            events = db.scalars(q.order_by(AgentEvent.ts.desc()).limit(LOG_EVENTS_SHOWN)).all()
        types = event_types()
        people = sorted(nm.items(), key=lambda x: x[1])
        return h.page(request, "a2_logs.html", {"_s": s, "tab": tab, "events": events, "files": rows, "names": nm, "types": types, "people": people,
                                                "matched": matched, "title": event_title, "zone": common.tz_label(),
                                                "f": {"type": type, "user": user, "since": start.strftime("%Y-%m-%d"),
                                                      "until": (end - timedelta(days=1)).strftime("%Y-%m-%d")}})

    def event_title(e) -> str:
        """In words, for the Logs page: an "error" event as the person report shows it (ClearSpeak started / closed is not
        an error), the server's own events by name; other types need none."""
        b = e.body if isinstance(e.body, dict) else {}
        if e.type == "error":
            w = problems.event(b)
            return ("" if w["level"] == problems.INFO else ("Error: " if w["level"] == problems.BAD else "Warning: ")) + w["title"]
        if e.type in ("status.problem", "status.cleared"):
            w = problems.status(str(b.get("problem") or ""), str(b.get("state") or ""))
            return ("Problem started: " if e.type == "status.problem" else "Fixed: ") + w["title"]
        return SERVER_EVENT_NAMES.get(e.type, "")

    @app.get("/logs/files/{file_id}")
    def logs_file(file_id: str, request: Request):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        try:
            f = db.get(AgentFile, file_id)
            if not f or f.org_id != admin.org_id or f.kind != "log" or not Path(f.path).exists() or admin.role == "supervisor":
                h.deny(db, "No such log.")
            # One line per download: not for a HEAD, nor for the later parts of a resumed or split download.
            if request.method == "GET" and request.headers.get("range", "bytes=0-").startswith("bytes=0-"):
                h.audit(db, request, admin, "log_download", "agent_file", f.id, file=f"{f.day} {f.name}")
            return FileResponse(f.path, filename=f"{f.day}_{f.name}.gz", media_type="application/gzip")
        finally:
            db.close()

    # ---- reports ------------------------------------------------------------------------------------------------------
    @app.get("/reports", response_class=HTMLResponse)
    def reports_page(request: Request, days: int = 7, export: int = 0, team: str = "", short: int = 0,
                     from_date: str = Query("", alias="from"), to_date: str = Query("", alias="to")):
        """Calls, talk time and features per agent. The period is whole days in the site's time zone, today included
        (days=1: today), or a custom From/To range (?from=YYYY-MM-DD&to=YYYY-MM-DD, both days included). Calls under
        SHORT_CALL_S seconds are left out unless `short=1`."""
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        days = max(1, min(days, 366))
        today = common.local_now().date()
        d0, d1, days, custom, range_error = _period(days, from_date, to_date)
        start = common.midnight(d0)
        since = int(start.timestamp() * 1000)
        until = int(common.midnight(d1 + timedelta(days=1)).timestamp() * 1000) if custom else None
        allowed = set(roles.users_in_scope(db, admin))
        tmap = user_team_map(db, admin.org_id)
        limit = roles.team_filter(db, admin)
        team_names = {t.id: t.name for t in teams_of(db, admin.org_id)}
        team_choices = {k: v for k, v in team_names.items() if limit is None or k in limit}
        if team:
            allowed = {u for u in allowed if tmap.get(u) == team}
        nm = names(db, admin.org_id)
        per = defaultdict(lambda: {"calls": 0, "seconds": 0, "nc": 0.0, "bvc": 0.0, "accent": 0.0, "pre_ok": 0, "pre_all": 0, "dose": None,
                                   "errors": 0, "warnings": 0, "short": 0})
        daily = defaultdict(lambda: {"calls": 0, "seconds": 0})
        q = select(AgentEvent).where(AgentEvent.org_id == admin.org_id, AgentEvent.ts >= since,
                                     AgentEvent.type.in_(["call.summary", "preshift", "exposure", "error", "status.problem"]))
        shorts = 0
        if until is not None:
            q = q.where(AgentEvent.ts < until)
        for e in db.scalars(q):
            if e.user_id not in allowed:
                continue
            p, b = per[e.user_id], e.body or {}
            if e.type == "call.summary":
                if short_call(b) and not short:
                    p["short"] += 1
                    shorts += 1
                    continue
                secs = _secs(b)
                p["calls"] += 1
                p["seconds"] += secs
                pct = b.get("features_pct") or {}
                for f in ("nc", "bvc", "accent"):
                    try:
                        p[f] += secs * float(pct.get(f, 0)) / 100
                    except (TypeError, ValueError):
                        pass
                day = common.local_ms(e.ts).strftime("%Y-%m-%d")
                daily[day]["calls"] += 1
                daily[day]["seconds"] += secs
            elif e.type == "preshift":
                p["pre_all"] += 1
                p["pre_ok"] += 1 if str(b.get("verdict", "")).lower() in ("good", "ok", "pass", "ready") else 0
            elif e.type == "exposure":
                try:
                    p["dose"] = max(p["dose"] or 0.0, float(b.get("dose_pct") or 0))
                except (TypeError, ValueError):
                    pass
            elif e.type == "status.problem":  # as the person report counts them (problems.history): red = error, yellow = warning
                level = problems.status(str(b.get("problem") or ""), str(b.get("state") or ""))["level"]
                p["errors" if level == problems.BAD else "warnings"] += 1
            elif problems.counts(b):
                p["errors" if problems.event(b)["level"] == problems.BAD else "warnings"] += 1
        rows = []
        for uid, p in per.items():
            secs = p["seconds"] or 0
            if not (p["calls"] or p["pre_all"] or p["dose"] is not None or p["errors"] or p["warnings"]):
                continue  # only short calls, which are left out
            rows.append({"uid": uid, "person": nm.get(uid, "?"), "calls": p["calls"], "minutes": round(secs / 60), "hours": hm(secs),
                         "nc": round(100 * p["nc"] / secs) if secs else None, "bvc": round(100 * p["bvc"] / secs) if secs else None,
                         "accent": round(100 * p["accent"] / secs) if secs else None, "preshift": f"{p['pre_ok']}/{p['pre_all']}" if p["pre_all"] else "no check run",
                         "pre_ok": p["pre_ok"], "pre_all": p["pre_all"], "dose": round(p["dose"]) if p["dose"] is not None else None,
                         "errors": p["errors"], "warnings": p["warnings"], "team": team_names.get(tmap.get(uid, ""), "")})
        rows.sort(key=lambda x: -x["minutes"])
        blank = lambda v: "" if v is None else v  # noqa: E731  (no data: an empty cell, not 0)
        if export:
            db.close()
            head = ["person", "calls", "talk minutes", "noise %", "background voices %", "accent %", "pre-shift passed", "max hearing dose %", "errors",
                    "warnings", "team"]
            return _csv([head] + [[x["person"], x["calls"], x["minutes"], blank(x["nc"]), blank(x["bvc"]), blank(x["accent"]),
                                   x["preshift"] if x["pre_all"] else "", blank(x["dose"]), x["errors"], x["warnings"], x["team"]]
                                  for x in rows], f"clearspeak-report-{from_date}_to_{to_date}.csv" if custom else f"clearspeak-report-{days}d.csv")
        # Headline numbers: talk-time shares across everyone, pre-shift checks passed, the same length of time before.
        secs_all = sum(p["seconds"] for p in per.values())
        pre_all, pre_ok = sum(p["pre_all"] for p in per.values()), sum(p["pre_ok"] for p in per.values())
        before = sum(1 for u, body in db.execute(select(AgentEvent.user_id, AgentEvent.body).where(
            AgentEvent.org_id == admin.org_id, AgentEvent.type == "call.summary", AgentEvent.ts >= since - days * 86_400_000,
            AgentEvent.ts < since)) if u in allowed and (short or not short_call(body)))
        calls_now = sum(x["calls"] for x in rows)
        total = {"calls": calls_now, "minutes": sum(x["minutes"] for x in rows), "agents": sum(1 for x in rows if x["calls"]), "hours": hm(secs_all),
                 "talk_h": round(secs_all / 3600), "avg": f"{int(secs_all / calls_now) // 60}:{int(secs_all / calls_now) % 60:02d}" if calls_now else "0:00",
                 "accent": round(100 * sum(p["accent"] for p in per.values()) / secs_all) if secs_all else None,
                 "preshift": round(100 * pre_ok / pre_all) if pre_all else None, "pre_all": pre_all,
                 "dose80": sum(1 for x in rows if (x["dose"] or 0) >= 80), "before": before,
                 "change": change_pct(calls_now, before), "shorts": shorts, "short_s": SHORT_CALL_S}
        # Calls per day (per week beyond a month), every day shown even without calls. Days start at local midnight.
        weekly = days > 31
        buckets = {}
        for i in range(days):
            d = start.date() + timedelta(days=i)
            k = (d - timedelta(days=d.weekday())) if weekly else d
            buckets.setdefault(k.isoformat(), {"calls": 0, "seconds": 0.0, "accent": 0.0})
        for k, v in daily.items():
            d = datetime.strptime(k, "%Y-%m-%d").date()
            b = buckets.get(((d - timedelta(days=d.weekday())) if weekly else d).isoformat())
            if b is not None:
                b["calls"] += v["calls"]
                b["seconds"] += v["seconds"]
        top = max((v["calls"] for v in buckets.values()), default=0) or 1
        first_week = start.date() - timedelta(days=start.date().weekday())
        chart = [{"day": k, "label": ("w/c " if weekly else "") + datetime.strptime(k, "%Y-%m-%d").strftime("%a %d" if not weekly else "%d %b"),
                  "calls": v["calls"], "h": round(100 * v["calls"] / top),
                  # a week the period starts or ends inside, and today, are not whole: say so on the bar
                  "partial": (weekly and (k == first_week.isoformat() and start.date() != first_week or k == sorted(buckets)[-1]))
                  or (not weekly and k == today.isoformat())}
                 for k, v in sorted(buckets.items())]
        return h.page(request, "a2_reports.html", {"_s": s, "rows": rows, "days": days, "total": total, "team": team, "teams": team_choices,
                                                   "chart": chart, "weekly": weekly, "short": short, "zone": common.tz_label(),
                                                   "custom": custom, "range_error": range_error, "from_date": from_date, "to_date": to_date,
                                                   "daily": sorted(((k, v["calls"], round(v["seconds"] / 60)) for k, v in daily.items()), reverse=True)})

    @app.get("/reports/person/{user_id}", response_class=HTMLResponse)
    def report_person(user_id: str, request: Request, days: int = 30, export: int = 0, by: str = "day", part: str = "", hk: str = "",
                      hn: int = 200, short: int = 0, from_date: str = Query("", alias="from"), to_date: str = Query("", alias="to")):
        """One agent: what ClearSpeak runs with now, talk time per day / week / month, how much of it each feature was on,
        every error and warning (also past PC problems, with when they were fixed) and every call.
        export=1 calls CSV, 2 the day/week/month table, 3 errors and warnings, 4 the history. part=now: only the "Now" box
        (refreshed by the page). hk = one kind of history entry (history.KINDS), hn = how many history entries to show.
        Days are whole days in the site's time zone, today included; calls under SHORT_CALL_S seconds are left out unless short=1."""
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        user = db.get(User, user_id)
        if not user or user.org_id != admin.org_id or user_id not in set(roles.users_in_scope(db, admin)):
            h.deny(db, "That person is not one of yours.")
        days = max(1, min(days, 366))
        by = by if by in ("day", "week", "month") else "day"
        d0, d1, days, custom, _ = _period(days, from_date, to_date)  # custom range: site-time days, both ends included
        until_ms = int(common.midnight(d1 + timedelta(days=1)).timestamp() * 1000) if custom else None
        period = f"{from_date}_to_{to_date}" if custom else f"{days}d"
        qr = f"from={from_date}&to={to_date}" if custom else f"days={days}"
        now_pcs, live_now = [], set()
        for d in db.scalars(select(Device).where(Device.org_id == admin.org_id, Device.user_id == user_id, Device.status == "active")):
            lv = db.get(AgentLive, d.id)
            st = (lv.state if lv else {}) or {}
            feats = st.get("features") if isinstance(st.get("features"), dict) else {}
            online = api.is_online(lv)
            if online and st.get("state") in ("error", "attention"):
                live_now.add(d.id)
            now_pcs.append({"code": d.device_code[:9], "online": online, "in_call": bool(st.get("in_call")) and online,
                            "nc": bool(feats.get("nc")), "bvc": bool(feats.get("bvc")), "accent": bool(feats.get("accent")),
                            "voice": st.get("accent_voice", ""), "version": st.get("app_version") or d.app_version, "call_app": st.get("call_app", ""),
                            "state": st.get("state", ""), "problem": str(st.get("problem") or "")[:600],
                            "why": problems.status(str(st.get("problem") or "")[:600], str(st.get("state") or "")),
                            "spec": problems.spec_now(st), "speaker": problems.speaker_now(st), "health": problems.health_now(st) if online else None,
                            "last": _aware(lv.last_at) if lv else _aware(d.last_seen_at)})
        if part == "now":
            return h.page(request, "a2_report_person_now.html", {"_s": s, "pcs": now_pcs})
        since = int(common.midnight(d0).timestamp() * 1000)
        q = select(AgentEvent).where(AgentEvent.org_id == admin.org_id, AgentEvent.user_id == user_id, AgentEvent.ts >= since,
                                     AgentEvent.type.in_(["call.summary", "preshift", "exposure", *problems.HISTORY_TYPES])).order_by(AgentEvent.ts)
        if until_ms is not None:
            q = q.where(AgentEvent.ts < until_ms)

        def key(ts: int) -> str:
            d = common.local_ms(ts).date()
            if by == "week":
                return (d - timedelta(days=d.weekday())).isoformat()
            return d.strftime("%Y-%m") if by == "month" else d.isoformat()

        def label(k: str) -> str:
            if by == "month":
                return datetime.strptime(k, "%Y-%m").strftime("%B %Y")
            d = datetime.strptime(k, "%Y-%m-%d")
            return "Week of " + d.strftime("%d %b %Y") if by == "week" else d.strftime("%a %d %b %Y")

        def blank():
            return {"calls": 0, "seconds": 0.0, "nc": 0.0, "bvc": 0.0, "accent": 0.0, "pre_ok": 0, "pre_all": 0, "dose": None,
                    "errors": 0, "warnings": 0}

        calls, periods, active = [], defaultdict(blank), set()
        tot = blank()
        spk = {k: 0.0 for _, k, _ in problems.SPEAKER_FEATURES}  # seconds each speaker feature was on (0.3.5+ calls)
        spk_secs = 0.0
        voices, apps = defaultdict(float), defaultdict(int)
        hist_rows = []
        shorts = 0
        for e in db.scalars(q):
            b = e.body or {}
            if e.type == "call.summary":
                if short_call(b) and not short:
                    shorts += 1
                    continue
                per = periods[key(e.ts)]
                secs = float(b.get("duration_s") or 0)
                pct = b.get("features_pct") or {}
                f = {}
                for k in ("nc", "bvc", "accent"):
                    try:
                        f[k] = max(0.0, min(100.0, float(pct.get(k) or 0)))
                    except (TypeError, ValueError):
                        f[k] = 0.0
                active.add(common.local_ms(e.ts).date())
                for bucket in (tot, per):
                    bucket["calls"] += 1
                    bucket["seconds"] += secs
                    for k in ("nc", "bvc", "accent"):
                        bucket[k] += secs * f[k] / 100
                voice = str(b.get("accent_voice") or "")
                if voice and f["accent"] > 0:
                    voices[voice] += secs * f["accent"] / 100
                app_names = [str(a) for a in (b.get("apps") or []) if a][:3]
                for a in app_names:
                    apps[a] += 1
                side = {}
                for _, k, _label in problems.SPEAKER_FEATURES:
                    try:
                        if pct.get(k) is not None:
                            side[k] = max(0.0, min(100.0, float(pct[k])))
                    except (TypeError, ValueError):
                        pass
                if side:
                    spk_secs += secs
                    for k, v in side.items():
                        spk[k] += secs * v / 100
                calls.append({"id": str(b.get("call_id") or ""), "ts": e.ts, "secs": secs, "apps": ", ".join(app_names), "f": f,
                              "voice": voice, "mic": str(b.get("mic") or ""), "side": side})
            elif e.type == "preshift":
                ok = 1 if str(b.get("verdict", "")).lower() in ("good", "ok", "pass", "ready") else 0
                for bucket in (tot, periods[key(e.ts)]):
                    bucket["pre_all"] += 1
                    bucket["pre_ok"] += ok
            elif e.type == "exposure":
                try:
                    v = float(b.get("dose_pct") or 0)
                except (TypeError, ValueError):
                    continue
                for bucket in (tot, periods[key(e.ts)]):
                    bucket["dose"] = max(bucket["dose"] or 0.0, v)
            else:
                hist_rows.append((e.ts, e.device_id, e.user_id, e.type, b))
        errors = problems.history(hist_rows, live_now)
        for x in errors:
            for bucket in (tot, periods[key(x["ts"])]):
                bucket["errors" if x["level"] == problems.BAD else "warnings"] += 1
            x["day"] = common.local_ms(x["ts"]).strftime("%Y-%m-%d")
            x["took"] = problems.took(x["until"] - x["ts"]) if x["until"] else ""
        calls.reverse()
        share = lambda b, k: round(100 * b[k] / b["seconds"]) if b["seconds"] else None  # None: no talk time, no figure
        dose = lambda b: round(b["dose"]) if b["dose"] is not None else None  # None: the PC sent no hearing figure
        prow = [{"key": k, "label": label(k), "calls": v["calls"], "hours": hm(v["seconds"]), "minutes": round(v["seconds"] / 60),
                 "nc": share(v, "nc"), "bvc": share(v, "bvc"), "accent": share(v, "accent"),
                 "preshift": f"{v['pre_ok']}/{v['pre_all']}" if v["pre_all"] else "no check run", "pre_all": v["pre_all"], "dose": dose(v),
                 "errors": v["errors"], "warnings": v["warnings"]}
                for k, v in sorted(periods.items(), reverse=True)]
        owner_view = admin.role == "owner"  # admin actions come from the audit log, which only the owner reads
        hist_all, hist_capped = history.build(db, admin, user_id, since, owner_view, with_cap=True)
        if until_ms is not None:
            hist_all = [x for x in hist_all if x["ts"] < until_ms]
        hist_counts = {k: sum(1 for x in hist_all if x["kind"] == k) for k in history.KINDS if k != "admin" or owner_view}
        hk = hk if hk in hist_counts else ""
        hist = [x for x in hist_all if not hk or x["kind"] == hk]
        hn = max(50, min(hn, history.MAX_ROWS))
        hist_calls = [x for x in hist_all if x["kind"] == "calls"]  # the page shows calls only; the rest is on Technical
        call_days: list[dict] = []
        for x in hist_calls[:hn]:
            if not call_days or call_days[-1]["day"] != x["day"]:
                call_days.append({"day": x["day"], "calls": []})
            call_days[-1]["calls"].append(x)
        n_by_day = {}
        for x in hist_calls:
            n_by_day[x["day"]] = n_by_day.get(x["day"], 0) + 1
        for g in call_days:
            g["total"] = n_by_day[g["day"]]
        fname = api.safe(user.name or "agent", 40)
        utc = lambda ms: common.local_ms(ms).strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731  (the site's time zone, as on the page)
        zone = common.tz_label()
        cell = lambda v: "" if v is None else v  # noqa: E731
        if export == 1:
            db.close()
            head = [f"start ({zone})", "minutes", "call app", "noise %", "background voices %", "accent %", "accent voice", "microphone",
                    *[f"{label.lower()} %" for _, _, label in problems.SPEAKER_FEATURES]]
            return _csv([head] + [[utc(c["ts"]), round(c["secs"] / 60, 1),
                                   c["apps"], round(c["f"]["nc"]), round(c["f"]["bvc"]), round(c["f"]["accent"]), c["voice"], c["mic"],
                                   *[round(c["side"][k]) if k in c["side"] else "" for _, k, _ in problems.SPEAKER_FEATURES]] for c in calls],
                        f"clearspeak-{fname}-{period}.csv")
        if export == 2:
            db.close()
            head = [{"day": "day", "week": "week starting", "month": "month"}[by], "calls", "talk minutes", "noise %", "background voices %",
                    "accent %", "pre-shift passed", "max hearing dose %", "errors", "warnings"]
            return _csv([head] + [[x["key"], x["calls"], x["minutes"], cell(x["nc"]), cell(x["bvc"]), cell(x["accent"]),
                                   x["preshift"] if x["pre_all"] else "", cell(x["dose"]), x["errors"],
                                   x["warnings"]] for x in prow], f"clearspeak-{fname}-{ {'day': 'daily', 'week': 'weekly', 'month': 'monthly'}[by] }-{period}.csv")
        if export == 3:
            db.close()
            head = [f"start ({zone})", "level", "what", "reason (from the PC)", "how to fix", f"fixed ({zone})", "lasted", "still now"]
            return _csv([head] + [[utc(x["ts"]), "error" if x["level"] == problems.BAD else "warning", x["title"], x["why"], x["fix"],
                                   utc(x["until"]) if x["until"] else "", x["took"], "yes" if x["now"] else ""] for x in errors],
                        f"clearspeak-{fname}-errors-{period}.csv")
        if export == 4:
            db.close()
            head = [f"time ({zone})", "kind", "level", "what", "details"]
            lv = {"ok": "ok", "bad": "error", "warn": "warning", "info": ""}
            return _csv([head] + [[utc(x["ts"]), history.KINDS[x["kind"]], lv[x["level"]], x["title"], x["detail"]] for x in hist],
                        f"clearspeak-{fname}-history-{period}.csv")
        recs = {}
        ids = [c["id"] for c in calls if c["id"]]
        if ids:
            for f in db.scalars(select(AgentFile).where(AgentFile.org_id == admin.org_id, AgentFile.kind == "recording",
                                                         AgentFile.complete.is_(True), AgentFile.call_id.in_(ids[:500]))):
                recs[f.call_id] = f.id
        # Recording time: every complete recording of this person in the period (the tile that opens the daily report).
        rq = select(AgentFile.duration_s).where(AgentFile.org_id == admin.org_id, AgentFile.user_id == user_id, AgentFile.kind == "recording",
                                                AgentFile.complete.is_(True), AgentFile.start_ms >= since)
        if until_ms is not None:
            rq = rq.where(AgentFile.start_ms < until_ms)
        rec_list = [float(x or 0) for x in db.scalars(rq)]
        summary = {"calls": tot["calls"], "hours": hm(tot["seconds"]), "avg": hm(tot["seconds"] / tot["calls"]) if tot["calls"] else "0:00",
                   "rec_hours": hm(sum(rec_list)), "recs": len(rec_list),
                   "nc": share(tot, "nc"), "bvc": share(tot, "bvc"), "accent": share(tot, "accent"),
                   "preshift": f"{tot['pre_ok']} of {tot['pre_all']}" if tot["pre_all"] else "no check run", "dose": dose(tot),
                   "errors": tot["errors"] + tot["warnings"], "red": tot["errors"], "yellow": tot["warnings"],
                   "active_days": len(active), "per_day": hm(tot["seconds"] / len(active)) if active else "0:00",
                   # caller-side features that were on at some point (the PC sends 0 for every one that is off)
                   "speaker": [(label, round(100 * spk[k] / spk_secs)) for _, k, label in problems.SPEAKER_FEATURES if spk[k] > 0] if spk_secs else None,
                   "speaker_off": [label for _, k, label in problems.SPEAKER_FEATURES if spk_secs and spk[k] <= 0],
                   "shorts": shorts, "short_s": SHORT_CALL_S}
        # Agent-side features this person may not use (off by the rules, or not in the plan): "Off" rather than 0%.
        org = db.get(Org, admin.org_id)
        rules = pol.effective(db, org, user_id)[0].get("features", {}) if org else {}
        summary["off"] = {f: ("Not in the plan" if f not in (org.features or []) else "Off by the rules")
                          for f in ("nc", "bvc", "accent") if (rules.get(f) or {}).get("mode") == "off"}
        tid = user_team_map(db, admin.org_id).get(user_id)
        team = (db.get(Team, tid).name if tid and db.get(Team, tid) else "")
        return h.page(request, "a2_report_person.html", {
            "_s": s, "user": user, "team": team, "days": days, "by": by, "custom": custom, "qr": qr, "summary": summary, "periods": prow, "calls": calls[:300],
            "more": max(0, len(calls) - 300), "recs": recs, "errors": errors[:500], "open_now": sum(1 for x in errors if x["now"]),
            "hist": hist[:hn], "hist_total": len(hist), "hist_all": len(hist_all), "hist_counts": hist_counts, "hist_kinds": history.KINDS,
            "hk": hk, "hn": hn, "speaker_features": problems.SPEAKER_FEATURES, "hist_capped": hist_capped, "hist_max": history.MAX_ROWS,
            "short": short, "zone": zone, "errors_total": tot["errors"] + tot["warnings"], "call_days": call_days, "calls_total": len(hist_calls),
            "can_logs": admin.role != "supervisor", "pcs": now_pcs, "can_listen": "listen" in roles.rights(db, admin),
            "voices": sorted(((v, hm(sec)) for v, sec in voices.items()), key=lambda x: x[0]), "apps": sorted(apps.items(), key=lambda x: -x[1])[:5]})

    # ---- recordings ------------------------------------------------------------------------------------------------------
    @app.get("/recordings", response_class=HTMLResponse)
    def recordings_page(request: Request, user: str = "", since: str = "", until: str = "", q: str = "", min_s: int = 0):
        if app.state.mode == "onprem":  # the Calls page shows recordings with their calls (same filters)
            qs = request.url.query
            return h.go("/calls" + (f"?{qs}" if qs else ""))
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        now = datetime.now(timezone.utc)
        start, end = _day(since, now - timedelta(days=7)), _day(until, now) + timedelta(days=1)
        allowed = set(roles.users_in_scope(db, admin))
        query = select(AgentFile).where(AgentFile.org_id == admin.org_id, AgentFile.kind == "recording", AgentFile.complete.is_(True),
                                        AgentFile.created_at >= start, AgentFile.created_at < end, AgentFile.duration_s >= max(0, min_s))
        if user:
            query = query.where(AgentFile.user_id == user)
        files = [f for f in db.scalars(query.order_by(AgentFile.created_at.desc()).limit(500)) if f.user_id in allowed]
        texts = {}
        if files:
            for t in db.scalars(select(Transcript).where(Transcript.org_id == admin.org_id, Transcript.call_id.in_([f.call_id for f in files]))):
                texts[(t.device_id, t.call_id)] = t.text
        if q.strip():
            needle = q.strip().lower()
            files = [f for f in files if needle in texts.get((f.device_id, f.call_id), "").lower()]
        nm = names(db, admin.org_id)
        return h.page(request, "a2_recordings.html", {"_s": s, "files": files, "names": nm, "has_text": texts,
                                                      "people": sorted(((u, nm.get(u, "?")) for u in allowed), key=lambda x: x[1]),
                                                      "f": {"user": user, "since": start.strftime("%Y-%m-%d"), "until": (end - timedelta(days=1)).strftime("%Y-%m-%d"),
                                                            "q": q, "min_s": min_s}, "rights": roles.rights(db, admin)})

    def recording(db, admin, rec_id) -> AgentFile:
        f = db.get(AgentFile, rec_id)
        if not f or f.org_id != admin.org_id or f.kind != "recording" or f.user_id not in set(roles.users_in_scope(db, admin)):
            h.deny(db, "No such recording.")
        return f

    @app.get("/recordings/{rec_id}", response_class=HTMLResponse)
    def recording_page(rec_id: str, request: Request, msg: str = ""):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        f = recording(db, admin, rec_id)
        if app.state.mode == "onprem":  # one page per call: recording, transcript and summary together
            from ..ui2.calls import call_key

            db.close()
            qs = request.url.query
            return h.go(f"/calls/{call_key(f.device_id, f.call_id, rec_id=f.id)}" + (f"?{qs}" if qs else ""))
        t = db.scalar(select(Transcript).where(Transcript.device_id == f.device_id, Transcript.call_id == f.call_id))
        summary = call_summary(db, f)
        return h.page(request, "a2_recording.html", {"_s": s, "f": f, "t": t, "person": names(db, admin.org_id).get(f.user_id, "?"),
                                                     "rights": roles.rights(db, admin), "msg": msg, "summary": summary})

    def call_summary(db, f: AgentFile) -> dict | None:
        """The PC's call.summary event for this recording (same call id), when it has arrived."""
        q = select(AgentEvent).where(AgentEvent.device_id == f.device_id, AgentEvent.type.in_(["call.summary", "call.quality"]))
        if f.start_ms:
            q = q.where(AgentEvent.ts >= f.start_ms - 86_400_000, AgentEvent.ts <= f.start_ms + 2 * 86_400_000)
        out = {}
        for e in db.scalars(q.order_by(AgentEvent.ts.desc()).limit(2000)):
            if (e.body or {}).get("call_id") == f.call_id:
                out[e.type] = e.body
        return out or None

    def call_recordings(db, f: AgentFile) -> list[AgentFile]:
        """Every recording file of `f`'s call (just `f` when it has no call id)."""
        if not f.call_id:
            return [f]
        return list(db.scalars(select(AgentFile).where(AgentFile.org_id == f.org_id, AgentFile.device_id == f.device_id,
                                                       AgentFile.kind == "recording", AgentFile.call_id == f.call_id)
                               .order_by(AgentFile.start_ms, AgentFile.created_at)))

    @app.get("/recordings/{rec_id}/audio")
    def recording_audio(rec_id: str, request: Request, download: int = 0, mix: int = 0, whole: int = 0):
        """The recording as stored (agent left, caller right), or with `mix=1` both sides in both ears (a mono copy,
        made once and kept two days), to play or (`download=1`) to save. With `whole=1`, a call recorded in several
        files is one file: the parts on the call's time line (wavmix.joined)."""
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        try:
            f = recording(db, admin, rec_id)
            need = "download" if download else "listen"
            if need not in roles.rights(db, admin):
                h.deny(db, f"You do not have the right to {need} recordings.")
            if not f.path or not Path(f.path).exists():
                h.deny(db, "This recording's file is no longer on the server (deleted by the retention rule, or moved).")
            path, fmt = Path(f.path), f.fmt
            if whole and (parts := wavmix.call_parts(recs := call_recordings(db, f))):
                try:
                    path = wavmix.joined(parts, api.data_dir() / "cache" / "joined" / wavmix.joined_name(recs))
                except (OSError, ValueError, struct.error) as e:
                    h.deny(db, f"Could not join the parts of this call ({e}). Play or download the parts one by one.")
            if mix and fmt == "wav":
                try:
                    path = wavmix.mixed(path)
                except (OSError, ValueError, struct.error) as e:
                    h.deny(db, f"Could not make the both-ears copy of this recording ({e}). Download the original instead.")
            # Every play and download is in the audit log; a browser fetches the file in ranges, so only the first one counts.
            if download or request.headers.get("range", "bytes=0-").startswith("bytes=0-"):
                h.audit(db, request, admin, "recording_download" if download else "recording_play", "agent_file", f.id)
            media = {"wav": "audio/wav", "opus": "audio/ogg", "ogg": "audio/ogg", "webm": "audio/webm"}.get(fmt, "application/octet-stream")
            return FileResponse(path, media_type=media, filename=download_name(db, admin, f, bool(mix)) if download else None,
                                content_disposition_type="attachment" if download else "inline")
        finally:
            db.close()

    def download_name(db, admin, f: AgentFile, mixed: bool) -> str:
        """`<person>_<YYYY-MM-DD_HHMM>_<call id>[_both-ears].<fmt>`: who and when, readable in a Downloads folder."""
        who = api.safe(names(db, admin.org_id).get(f.user_id, "agent"), 40) or "agent"
        when = datetime.fromtimestamp(f.start_ms / 1000, timezone.utc).astimezone() if f.start_ms else _aware(f.created_at).astimezone()
        return f"{who}_{when:%Y-%m-%d_%H%M}_{api.safe(f.call_id or f.id, 40)}{'_both-ears' if mixed else ''}.{f.fmt}"

    @app.post("/recordings/{rec_id}/hold")
    def recording_hold(rec_id: str, request: Request, csrf: str = Form("")):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            f = recording(db, admin, rec_id)
            on = not f.legal_hold
            for g in call_recordings(db, f):  # a call recorded in several files is protected (or not) as a whole
                g.legal_hold = on
            db.commit()
            h.audit(db, request, admin, "recording_hold" if f.legal_hold else "recording_unhold", "agent_file", f.id)
            return h.go(f"/recordings/{rec_id}", "Protected: this recording will not be deleted." if f.legal_hold else "No longer protected from deletion.")
        finally:
            db.close()

    @app.post("/recordings/{rec_id}/delete")
    def recording_delete(rec_id: str, request: Request, csrf: str = Form("")):
        s, r = org_session(request, csrf)
        if r:
            return r
        db, admin, _ = s
        try:
            f = recording(db, admin, rec_id)
            if "delete" not in roles.rights(db, admin) or admin.role == "auditor":
                return h.go(f"/recordings/{rec_id}", error="You do not have the right to delete recordings.")
            recs = call_recordings(db, f)  # the whole call: every file it was recorded in
            if any(g.legal_hold for g in recs):
                return h.go(f"/recordings/{rec_id}", error="This recording is protected from deletion.")
            for g in recs:
                if g.path:  # an upload that never finished has no file yet (and "" would mean this folder)
                    Path(g.path).unlink(missing_ok=True)
                    wavmix.drop(g.path)
                shutil.rmtree(api.data_dir() / "parts" / g.id, ignore_errors=True)  # pieces of an unfinished upload
                # The call's summary and transcript stay (the confirm text says so): only the sound is deleted.
                db.delete(g)
            wavmix.drop_joined(api.data_dir() / "cache" / "joined", f.device_id, f.call_id or "")
            db.commit()
            h.audit(db, request, admin, "recording_delete", "agent_file", rec_id)
            return h.go("/recordings", "Recording deleted. The call's summary and transcript stay.")
        finally:
            db.close()

    # ---- updates ------------------------------------------------------------------------------------------------------
    @app.get("/updates", response_class=HTMLResponse)
    def updates_page(request: Request, msg: str = "", error: str = ""):
        s, r = org_session(request, manage=True)
        if r:
            return r
        db, admin, _ = s
        rels = db.scalars(select(Release).where(Release.org_id == admin.org_id).order_by(Release.created_at.desc())).all()
        pcs = update_rows(db, admin)
        versions = defaultdict(int)
        for p in pcs:
            versions[p["version"] or "?"] += 1
        versions = sorted(versions.items(), key=lambda x: api.version_tuple(x[0]), reverse=True)
        # Per release: PCs running it, PCs offered it (waiting) and PCs whose install of it failed.
        stats = {r.version: {"installed": 0, "waiting": 0, "failed": 0} for r in rels}
        for p in pcs:
            if p["version"] in stats:
                stats[p["version"]]["installed"] += 1
            if p["bad"] and p["fail_version"] in stats:
                stats[p["fail_version"]]["failed"] += 1
            elif p["target"] in stats:
                stats[p["target"]]["waiting"] += 1
        newest = versions[0][0] if versions and versions[0][0] != "?" else ""
        newest_pct = round(100 * versions[0][1] / len(pcs)) if newest and pcs else 0
        # PCs that need a hand: a failed install, offered but offline for over a day, or waiting for the agent's click.
        now = datetime.now(timezone.utc)
        hands = []
        for p in pcs:
            if p["bad"]:
                why = f"Install of {p['fail_version'] or p['target']} failed: {p['upd_error'] or 'no reason sent'}"
            elif p["target"] and not p["online"] and p["last"] and now - p["last"] > timedelta(days=1):
                n = (now - p["last"]).days
                why = f"PC offline for {n} day{'s' if n != 1 else ''}; {p['target']} waits for it"
            elif p["target"] and p["upd_state"] == "manual":
                why = f"Waiting for the agent to click Update now ({p['target']})"
            else:
                continue
            hands.append({**p, "why": why})
        return h.page(request, "a2_updates.html", {"_s": s, "rels": rels, "pcs": pcs, "versions": versions, "stats": stats, "newest": newest,
                                                   "newest_pct": newest_pct, "hands": hands, "msg": msg, "error": error})

    def update_rows(db, admin):
        """Every PC in scope: what it runs, what the admin chose, what it should get and how its update is going."""
        allowed = set(roles.users_in_scope(db, admin))
        nm = names(db, admin.org_id)
        pins = {p.device_id: p for p in db.scalars(select(UpdatePin).where(UpdatePin.org_id == admin.org_id))}
        out, rings = [], {}
        for d in db.scalars(select(Device).where(Device.org_id == admin.org_id, Device.status == "active")):
            if d.user_id not in allowed:
                continue
            lv = db.get(AgentLive, d.id)
            st = (lv.state if lv else {}) or {}
            version = str(st.get("app_version") or d.app_version or "")
            if d.user_id not in rings:
                org = db.get(Org, d.org_id)
                rings[d.user_id] = pol.effective(db, org, d.user_id)[0]["settings"].get("update_ring", "everyone")
            ring = rings[d.user_id]
            pin = pins.get(d.id)
            target = api.release_for(db, d, ring, version)
            upd = st.get("update") if isinstance(st.get("update"), dict) else {}
            if pin and pin.mode == "hold":
                choice = "Hold on this version"
            elif pin and pin.mode == "pin":
                choice = f"Version {pin.version}"
            else:
                choice = f"Ring: {pol.show_value('update_ring', ring)}"
            if target is None:
                status = "Up to date" if not (pin and pin.mode == "hold") else "Held"
            else:
                status = {"downloading": f"Downloading {target.version}", "ready": f"{target.version} waits for the call to end",
                          "installing": f"Installing {target.version}", "failed": f"{upd.get('version') or target.version} failed: {upd.get('error') or '?'}",
                          "manual": f"{target.version} offered: the agent clicks Update now"}.get(str(upd.get("state", "")), f"{target.version} offered")
            out.append({"id": d.id, "uid": d.user_id, "person": nm.get(d.user_id, "?"), "code": d.device_code[:9], "version": version, "choice": choice,
                        "pin": pin.version if pin and pin.mode == "pin" else "", "hold": bool(pin and pin.mode == "hold"),
                        "target": target.version if target else "", "status": status, "bad": upd.get("state") == "failed",
                        "online": api.is_online(lv), "last": _aware(lv.last_at) if lv else None, "upd_state": str(upd.get("state") or ""),
                        "fail_version": str(upd.get("version") or (target.version if target else "")) if upd.get("state") == "failed" else "",
                        "upd_error": str(upd.get("error") or "")[:160]})
        return sorted(out, key=lambda x: (x["person"].lower(), x["code"]))

    @app.post("/updates/pcs")
    async def updates_pcs(request: Request):
        form = await request.form()
        s, r = org_session(request, str(form.get("csrf", "")), manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            ids = [str(x) for x in form.getlist("dev")]
            action, version = str(form.get("action", "")), str(form.get("version", "")).strip()
            if not ids:
                return h.go("/updates", error="Tick at least one PC.")
            if action not in ("ring", "pin", "hold"):
                return h.go("/updates", error="Pick what these PCs should do.")
            if action == "pin" and not db.scalar(select(Release).where(Release.org_id == admin.org_id, Release.version == version)):
                return h.go("/updates", error="Pick a version that is uploaded.")
            allowed = set(roles.users_in_scope(db, admin))
            n = 0
            for dev_id in ids:
                d = db.get(Device, dev_id)
                if not d or d.org_id != admin.org_id or d.user_id not in allowed:
                    continue
                pin = db.get(UpdatePin, d.id)
                if action == "ring":
                    if pin:
                        db.delete(pin)
                else:
                    if pin is None:
                        pin = UpdatePin(device_id=d.id, org_id=d.org_id, mode=action)
                        db.add(pin)
                    pin.mode, pin.version, pin.set_by, pin.set_at = action, version if action == "pin" else "", admin.id, datetime.now(timezone.utc)
                n += 1
            db.commit()
            h.audit(db, request, admin, "update_choice", "devices", ",".join(ids)[:200], choice=action, version=version, pcs=n)
            what = {"ring": "follow their ring", "pin": f"get version {version}", "hold": "stay on their version"}[action]
            return h.go("/updates", f"{n} PC{'s' if n != 1 else ''} will {what}. They pick it up within about 15 seconds when online.")
        finally:
            db.close()

    @app.post("/updates")
    async def updates_upload(request: Request, csrf: str = Form(""), version: str = Form(...), ring: str = Form("pilot"), notes: str = Form(""),
                             file: UploadFile = File(...)):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            version = version.strip()
            if not re.fullmatch(r"\d+(\.\d+){1,3}([.-][A-Za-z0-9]+)?", version) or ring not in ("pilot", "everyone", "off"):
                return h.go("/updates", error="Enter a version like 1.5.0 and pick a ring.")
            if db.scalar(select(Release).where(Release.org_id == admin.org_id, Release.version == version)):
                return h.go("/updates", error="That version is already uploaded.")
            folder = api.data_dir() / "releases" / api.safe(admin.org_id)
            folder.mkdir(parents=True, exist_ok=True)
            fname = api.safe(file.filename or f"ClearSpeak-{version}.exe", 120)
            path = folder / f"{api.safe(version)}_{fname}"
            hsh, size = hashlib.sha256(), 0
            with path.open("wb") as out:
                while chunk := await file.read(1024 * 1024):
                    hsh.update(chunk)
                    size += len(chunk)
                    out.write(chunk)
            if size == 0:
                path.unlink(missing_ok=True)
                return h.go("/updates", error="The file is empty.")
            rel = Release(org_id=admin.org_id, version=version, ring=ring, notes=notes.strip()[:1000], path=str(path), filename=fname,
                          sha256=hsh.hexdigest(), size=size)
            db.add(rel)
            db.commit()
            h.audit(db, request, admin, "release_upload", "release", rel.id, version=version, ring=ring, sha256=rel.sha256)
            return h.go("/updates", f"Version {version} uploaded to the {ring} ring.")
        finally:
            db.close()

    @app.post("/updates/{rel_id}/ring")
    def updates_ring(rel_id: str, request: Request, csrf: str = Form(""), ring: str = Form(...)):
        s, r = org_session(request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            rel = db.get(Release, rel_id)
            if not rel or rel.org_id != admin.org_id or ring not in ("pilot", "everyone", "off"):
                return h.go("/updates", error="No such release.")
            rel.ring = ring
            db.commit()
            h.audit(db, request, admin, "release_ring", "release", rel.id, ring=ring)
            return h.go("/updates", f"Version {rel.version} is now in the {ring} ring.")
        finally:
            db.close()

    # ---- command history for the Live page ---------------------------------------------------------------------------------
    @app.get("/live/{device_id}/commands", response_class=HTMLResponse)
    def live_commands(device_id: str, request: Request):
        s, r = org_session(request)
        if r:
            return r
        db, admin, _ = s
        d = device_in_scope(db, admin, device_id)
        cmds = db.scalars(select(AgentCommand).where(AgentCommand.device_id == d.id).order_by(AgentCommand.created_at.desc()).limit(50)).all()
        return h.page(request, "a2_commands.html", {"_s": s, "cmds": cmds, "person": names(db, admin.org_id).get(d.user_id, "?")})

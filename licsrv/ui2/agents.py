"""ui2 pages: Agents (people, their PCs and licenses) and Add agents (installer settings, activation codes, offline licenses).

Everything is read from the existing tables; every action posts to the existing routes (/users, /licenses/..., /devices/...,
/downloads, /activate, /licenses/new, /teams/assign), so the business rules stay in one place."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import func, select

from .. import agent_api, service, tokens
from ..agent2.models import AgentEvent, EnrollToken, Team, UserTeam
from ..config import settings
from ..db import SessionLocal
from ..models import ActivationCode, Device, License, Org, User
from .common import initials, local_ms, org_session

PAGE_SIZE = 25
ENDING_DAYS = 14
STATUSES = (("active", "Active"), ("ending", "Ending soon"), ("waiting", "Waiting to enrol"), ("ended", "License ended"), ("off", "Switched off"))
UNINSTALL_REASON = "ClearSpeak was uninstalled from the PC"  # as agent2.api.UNINSTALL_REASON
FEATURE_SHORT = {"nc": "Noise", "bvc": "Voices", "accent": "Accent"}


def org_features(org: Org) -> list[str]:
    return [f for f in tokens.FEATURES if f in (org.features or [])]


def uninstalled_people(db, org_id: str) -> dict[str, int]:
    """People whose ClearSpeak was uninstalled from every PC they had (no license in force; the newest one ended by an
    uninstall): user id -> when (ms). Their seat is free; they are listed under Deactivated with all their data."""
    newest: dict[str, License] = {}
    active: set[str] = set()
    for lic in db.scalars(select(License).where(License.org_id == org_id).order_by(License.issued_at)):
        newest[lic.user_id] = lic
        if lic.status == "active":
            active.add(lic.user_id)
    gone = {u for u, lic in newest.items() if u not in active and lic.status == "revoked" and lic.revoked_reason == UNINSTALL_REASON}
    when: dict[str, int] = {}
    if gone:
        for e in db.scalars(select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.type == "app.uninstalled",
                                                     AgentEvent.user_id.in_(gone))):
            when[e.user_id] = max(when.get(e.user_id, 0), e.ts)
    return {u: when.get(u, 0) for u in gone}


def tab_counts(db, org_id: str) -> dict:
    """People / PCs / Licenses / Deactivated: people using ClearSpeak (not the deactivated ones), PCs with a license in
    force (distinct Device Codes), licenses in force (= seats used), people whose ClearSpeak was uninstalled."""
    everyone = db.scalar(select(func.count()).select_from(User).where(User.org_id == org_id)) or 0
    gone = len(uninstalled_people(db, org_id))
    codes = select(License.device_code).where(License.org_id == org_id, License.status == "active").distinct().subquery()
    pcs = db.scalar(select(func.count()).select_from(codes)) or 0
    return {"people": everyone - gone, "pcs": pcs, "licenses": service.seats_used(db, org_id), "deactivated": gone}


def person_rows(db, org: Org) -> list[dict]:
    """One row per person in the organisation, with team, PCs, features, status and license end."""
    aware = service.aware
    now = datetime.now(timezone.utc)
    users = db.scalars(select(User).where(User.org_id == org.id).order_by(User.name)).all()
    teams = {t.id: t.name for t in db.scalars(select(Team).where(Team.org_id == org.id))}
    team_of = dict(db.execute(select(UserTeam.user_id, UserTeam.team_id).join(User, User.id == UserTeam.user_id).where(User.org_id == org.id)).all())
    lics: dict[str, list[License]] = {}
    for lic in db.scalars(select(License).where(License.org_id == org.id, License.status == "active").order_by(License.expires_at)):
        lics.setdefault(lic.user_id, []).append(lic)
    devs = {d.license_id: d for d in db.scalars(select(Device).where(Device.org_id == org.id, Device.status == "active"))}
    pending: dict[str, list[str]] = {}
    for c in db.scalars(select(ActivationCode).where(ActivationCode.org_id == org.id, ActivationCode.used_at.is_(None)).order_by(ActivationCode.created_at)):
        if aware(c.expires_at) > now:
            pending[c.user_id] = list(c.features or [])
    gone = uninstalled_people(db, org.id)
    out = []
    for u in users:
        mine = lics.get(u.id, [])
        live = [x for x in mine if aware(x.expires_at) > now]
        feats: set[str] = set()
        for x in live or mine:
            feats.update(x.features or [])
        if not mine and u.id in pending:
            feats.update(pending[u.id])  # what the activation code waiting for them will give
        ends = max((aware(x.expires_at) for x in mine), default=None)
        days = min(((aware(x.expires_at) - now).days for x in live), default=None)
        if not u.active:
            st, ends = ("off", "Switched off", "bad"), None
        elif u.id in gone:
            st = ("deactivated", "Uninstalled " + local_ms(gone[u.id]).strftime("%d %b %Y") if gone[u.id] else "Uninstalled", "")
        elif not mine:
            st = ("waiting", "Waiting to enrol", "")
        elif not live:
            st = ("ended", "License ended", "bad")
        elif days <= ENDING_DAYS:
            st = ("ending", "Ends today" if days <= 0 else f"Ends in {days} day{'s' if days != 1 else ''}", "warn")
        else:
            st = ("active", "Active", "ok")
        pcs = len({x.device_code for x in mine})
        tid = team_of.get(u.id)
        out.append({
            "id": u.id, "name": u.name, "email": u.email, "employee_id": u.employee_id, "active": u.active, "initials": initials(u.name),
            "team_id": tid, "team": teams.get(tid, "No team"), "pcs": pcs, "pcs_label": f"{pcs} PC{'s' if pcs != 1 else ''}" if pcs else ("No PC (uninstalled)" if u.id in gone else "No PC yet"),
            "feats": feats, "status": st[0], "status_label": st[1], "status_cls": st[2], "ends": ends, "pending_code": u.id in pending,
            "licenses": [{"lic": x, "dev": devs.get(x.id), "online": agent_api.online_status(devs[x.id]) if x.id in devs else None,
                          "left": (aware(x.expires_at) - now).days} for x in mine],
        })
    return out


def filter_rows(rows: list[dict], q: str, team: str, status: str) -> list[dict]:
    q = q.strip().lower()
    if q:
        rows = [r for r in rows if q in f"{r['name']} {r['email']} {r['employee_id']}".lower()]
    if team == "none":
        rows = [r for r in rows if not r["team_id"]]
    elif team:
        rows = [r for r in rows if r["team_id"] == team]
    if status:
        rows = [r for r in rows if r["status"] == status]
    return rows


def token_status(t: EnrollToken) -> tuple[str, str]:
    if t.revoked:
        return "Access disabled", "bad"
    if t.expires_at and service.aware(t.expires_at) <= datetime.now(timezone.utc):
        return "Expired", "bad"
    if t.max_uses and t.uses >= t.max_uses:
        return "Used up", ""
    return "Active", "ok"


def msi_command(server_url: str, token: str = "[TOKEN]") -> str:
    """The silent MSI command exactly as the Downloads page (a2_downloads.html) gives it."""
    return f"msiexec /i ClearSpeak.msi /qn SERVER={server_url} ENROLL={token}"


def register(app, h) -> None:
    def counts_global(org_id):
        if not org_id:
            return None
        with SessionLocal() as db:
            return tab_counts(db, org_id)

    # The People / PCs / Licenses tabs are also drawn on /devices and /licenses on an Admin Server.
    h.templates.env.globals["agents_tab_counts"] = counts_global

    @app.get("/agents", response_class=HTMLResponse)
    def agents_page(request: Request, q: str = "", team: str = "", status: str = "", page: int = 1, export: int = 0, msg: str = "", error: str = "",
                    warn: str = "", add: str = "", name: str = "", email: str = "", employee_id: str = "", tab: str = ""):
        """People using ClearSpeak; tab=deactivated: people whose ClearSpeak was uninstalled (seat free, data kept)."""
        s, r = org_session(h, request, manage=True)
        if r:
            return r
        db, admin, _ = s
        org = db.get(Org, admin.org_id)
        tab = "deactivated" if tab == "deactivated" else ""
        rows = [r for r in person_rows(db, org) if (r["status"] == "deactivated") == bool(tab)]
        rows = filter_rows(rows, q, team, status)
        feats = org_features(org)
        if export:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Name", "Email", "Employee ID", "Team", "PCs", "Features", "Status", "License ends"])
            for p in rows:
                w.writerow([p["name"], p["email"], p["employee_id"], p["team"] if p["team_id"] else "", p["pcs"],
                            " ".join(FEATURE_SHORT.get(f, f) for f in feats if f in p["feats"]), p["status_label"],
                            p["ends"].strftime("%Y-%m-%d") if p["ends"] else ""])
            db.close()
            return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="agents.csv"'})
        total = len(rows)
        pages = max(1, -(-total // PAGE_SIZE))
        page = min(max(1, page), pages)
        shown = rows[(page - 1) * PAGE_SIZE: page * PAGE_SIZE]
        keep = {k: v for k, v in (("tab", tab), ("q", q), ("team", team), ("status", status)) if v}

        def link(**extra):
            qs = urlencode({**keep, **extra})
            return "/agents" + ("?" + qs if qs else "")

        teams = db.scalars(select(Team).where(Team.org_id == org.id).order_by(Team.name)).all()
        return h.page(request, "ui2_agents.html", {
            "_s": s, "rows": shown, "total": total, "page": page, "pages": pages,
            "prev_url": link(page=page - 1) if page > 1 else "", "next_url": link(page=page + 1) if page < pages else "",
            "export_url": link(export=1), "q": q, "team": team, "status": status, "team_list": teams, "statuses": STATUSES,
            "features": feats, "short": FEATURE_SHORT, "tab_counts": tab_counts(db, org.id), "msg": msg, "error": error, "warn": warn,
            "filtered": bool({k: v for k, v in keep.items() if k != "tab"}), "view": tab,
            "add_open": add == "1", "fv": {"name": name, "email": email, "employee_id": employee_id}})

    @app.post("/devices/{device_id}/uninstalled")
    async def device_uninstalled(device_id: str, request: Request):
        """The admin says ClearSpeak was removed from this PC (one removed before ClearSpeak 3.7.2, whose uninstaller does
        not tell the server, or a PC that is gone): the same as the PC's own uninstaller saying so."""
        from ..agent2.api import mark_uninstalled

        form = await request.form()
        s, r = org_session(h, request, str(form.get("csrf", "")), manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            dev = db.get(Device, device_id)
            if not dev or dev.org_id != admin.org_id:
                h.deny(db, "No such PC.")
            if dev.status != "active":
                return h.go("/agents?tab=deactivated", "That PC is no longer active.")
            name = (db.get(User, dev.user_id).name if db.get(User, dev.user_id) else "")
            mark_uninstalled(db, dev, datetime.now(timezone.utc))
            db.commit()
            h.audit(db, request, admin, "device_uninstalled", "device", dev.id, org_id=dev.org_id)
            return h.go("/agents?tab=deactivated", f"{name or 'The person'} moved to Deactivated: the seat is free and all their data is kept.")
        finally:
            db.close()

    @app.get("/agents/add", response_class=HTMLResponse)
    def add_agents_page(request: Request, msg: str = "", error: str = ""):
        s, r = org_session(h, request, manage=True)
        if r:
            return r
        db, admin, _ = s
        org = db.get(Org, admin.org_id)
        teams = db.scalars(select(Team).where(Team.org_id == org.id).order_by(Team.name)).all()
        names = {t.id: t.name for t in teams}
        toks = db.scalars(select(EnrollToken).where(EnrollToken.org_id == org.id).order_by(EnrollToken.created_at.desc())).all()
        rows = [{"t": t, "team": names.get(t.team_id, "No team"), "status": token_status(t)} for t in toks]
        p = getattr(app.state.keys, "problem", None)
        problem = p() if callable(p) else ""
        return h.page(request, "ui2_add_agents.html", {
            "_s": s, "rows": rows, "team_list": teams, "features": org_features(org), "short": FEATURE_SHORT, "server_url": settings.public_url,
            "command": msi_command(settings.public_url), "msg": msg, "error": error or problem})

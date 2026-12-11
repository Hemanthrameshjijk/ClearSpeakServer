"""Admin Server pages: first-run Setup (owner sign-in + activation code) and Plan and licence (certificate, check-in,
offline renewal). Setup without a sign-in only works while the server has no sign-ins at all, and only creates the
owner once the activation code from ClearSpeak has worked, so the code is what protects it."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from sqlalchemy import func, select

from .. import security, service
from ..config import settings
from ..db import SessionLocal
from ..models import AdminUser
from . import link


def _no_admins(db) -> bool:
    return (db.scalar(select(func.count()).select_from(AdminUser)) or 0) == 0


def register(app: FastAPI, h) -> None:
    signer: link.ServerSigner = app.state.keys

    @app.middleware("http")
    async def first_run(request: Request, call_next):
        """Before anyone can sign in, every page leads to Setup."""
        if request.url.path in ("/", "/login"):
            with SessionLocal() as db:
                if _no_admins(db):
                    return RedirectResponse("/setup", status_code=303)
        return await call_next(request)

    def solo(request: Request, ctx: dict, status: int = 200):
        base = {"error": "", "msg": "", "cloud_url": "", "first": True, "name": "", "email": ""}
        return h.templates.TemplateResponse(request, "setup.html", {**base, **ctx}, status_code=status)

    @app.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request):
        with SessionLocal() as db:
            first = _no_admins(db)
            cloud = link.get_link(db).cloud_url
            db.commit()
        if first:
            return solo(request, {"cloud_url": cloud})
        s = h.need(request)
        if not s:
            return h.login_redirect()
        h.owner_only(s)
        return h.page(request, "setup.html", {"_s": s, "first": False, "cloud_url": cloud, "error": "", "msg": "", "name": "", "email": ""})

    @app.post("/setup", response_class=HTMLResponse)
    def setup_submit(request: Request, csrf: str = Form(""), code: str = Form(...), cloud_url: str = Form(""), name: str = Form(""),
                     email: str = Form(""), password: str = Form(""), again: str = Form(""), move: str = Form("")):
        with SessionLocal() as db:
            first = _no_admins(db)
        s = None
        if not first:
            s = h.need(request, csrf)
            if not s:
                return h.login_redirect()
            h.owner_only(s)
        typed = {"cloud_url": cloud_url, "name": name, "email": email, "first": first}

        def fail(text: str, status: int = 400, move_org: str = ""):
            extra = {"move_org": move_org, "code": code if move_org else ""}
            if s:
                return h.page(request, "setup.html", {"_s": s, **typed, **extra, "error": text, "msg": ""}, status)
            return solo(request, {**typed, **extra, "error": text}, status)

        email = email.strip().lower()
        if first:
            if not name.strip() or not service.EMAIL.match(email):
                return fail("Enter the owner's name and email address.", 422)
            if len(password) < 12 or password != again:
                return fail("Use a password of at least 12 characters, typed the same twice.", 422)
        db = SessionLocal()
        try:
            try:
                if move and link.pending_move() and not first:
                    ln = link.confirm_move(db, signer)  # the owner ticked "move this server" after a refused code
                    h.audit(db, request, s[1], "server_move_org", "deployment", ln.deployment_id, org=ln.org_id)
                else:
                    ln = link.activate(db, signer, code, cloud_url or None)
            except link.OrgMismatch as e:
                db.rollback()
                return fail(str(e), 409, e.org_name)
            except link.LinkError as e:
                db.rollback()
                return fail(str(e), 502)
            if ln.status != "active":
                return fail(f"ClearSpeak Cloud says this organisation is {ln.status}. Contact ClearSpeak.", 403)
            if first:
                owner = AdminUser(org_id=ln.org_id, name=name.strip(), email=email, role="owner", password_hash=security.hash_password(password),
                                  totp_secret=security.new_totp_secret(), totp_enabled=False)
                db.add(owner)
                db.commit()
                h.audit(db, request, owner, "server_setup", "deployment", ln.deployment_id)
                return RedirectResponse("/login?msg=" + "Admin Server activated. Sign in as the owner.".replace(" ", "%20"), status_code=303)
            h.audit(db, request, s[1], "server_activate", "deployment", ln.deployment_id)
            return h.go("/plan", "Admin Server activated.")
        finally:
            db.close()
            if s:
                s[0].close()

    def plan_session(request: Request, csrf: str | None = None):
        s = h.need(request, csrf)
        if s:
            if (r := h.gate(s)) is not None:
                return None, r
            h.owner_only(s)
        return s, None

    @app.get("/plan", response_class=HTMLResponse)
    def plan_page(request: Request, msg: str = "", error: str = ""):
        s, r = plan_session(request)
        if r:
            return r
        if not s:
            return h.login_redirect()
        db = s[0]
        ln = link.get_link(db)
        db.commit()
        ent = ln.entitlement or {}
        try:
            paid_until = datetime.fromisoformat(ent["paid_until"]) if ent.get("paid_until") else None
        except ValueError:
            paid_until = None
        now = datetime.now(timezone.utc)
        aware = lambda d: d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)  # noqa: E731 - SQLite drops the zone
        return h.page(request, "plan.html", {"_s": s, "link": ln, "problem": signer.problem() or signer.warning(), "seats_used": service.seats_used(db, ln.org_id) if ln.org_id else 0,
                                             "unlimited": service.unlimited_seats(), "paid_until": paid_until,
                                             "plan_left": (aware(paid_until) - now).days if paid_until else None,
                                             "cert_left": (aware(ln.cert_exp) - now).days if ln.cert_exp else None,
                                             "checkin_hours": settings.server_checkin_hours, "msg": msg, "error": error})

    @app.post("/plan/checkin")
    def plan_checkin(request: Request, csrf: str = Form("")):
        s, r = plan_session(request, csrf)
        if r:
            return r
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            link.checkin(db, signer)
            h.audit(db, request, admin, "server_checkin")
            return h.go("/plan", "Checked in with ClearSpeak Cloud.")
        except link.LinkError as e:
            return h.go("/plan", error=str(e))
        finally:
            db.close()

    @app.get("/plan/request", response_class=PlainTextResponse)
    def plan_request(request: Request):
        s, r = plan_session(request)
        if r:
            return r
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            text = link.offline_request(db, signer)
            h.audit(db, request, admin, "server_offline_request")
        except link.LinkError as e:
            return h.go("/plan", error=str(e))
        finally:
            db.close()
        return PlainTextResponse(text, headers={"Content-Disposition": 'attachment; filename="clearspeak-renewal-request.txt"'})

    @app.post("/plan/import")
    def plan_import(request: Request, csrf: str = Form(""), answer: str = Form("")):
        s, r = plan_session(request, csrf)
        if r:
            return r
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            link.offline_import(db, signer, answer)
            h.audit(db, request, admin, "server_offline_import")
            return h.go("/plan", "Renewal imported.")
        except link.LinkError as e:
            return h.go("/plan", error=str(e))
        finally:
            db.close()

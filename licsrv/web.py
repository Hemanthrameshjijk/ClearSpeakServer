"""Web pages (server-rendered). They use the same session cookie and business rules as the JSON API; every form carries the
session's CSRF token in a hidden field.

Who sees what:  super admin (ClearNAI staff) = organisations, plans, everything;  owner = own organisation, billing, team;
admin = own organisation's users and licenses."""

from __future__ import annotations

import hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select

from . import agent_api, billing, security, service, tokens
from .config import call_form_enabled, settings
from .db import SessionLocal
from .models import AdminUser, AuditLog, CloudLink, Deployment, Device, License, Org, Payment, User

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.filters["rupees"] = lambda paise: f"₹{paise / 100:,.2f}"
templates.env.filters["day"] = lambda d: d.strftime("%d %b %Y") if d else "-"
# What the features are called in the app and on these pages. The short codes stay in tokens and the database.
FEATURE_NAMES = {"nc": "Noise cancellation", "bvc": "Background voice cancellation", "accent": "Accent conversion"}
FEATURE_HINTS = {"nc": "Removes fans, traffic, typing and other background noise.",
                 "bvc": "Removes other people talking nearby on the floor.",
                 "accent": "Converts the agent's speech to a US English accent."}
templates.env.filters["feature"] = lambda f: FEATURE_NAMES.get(f, f)
templates.env.filters["feature_short"] = lambda f: {"nc": "Noise", "bvc": "Background voices", "accent": "Accent"}.get(f, f)
templates.env.globals["feature_hint"] = lambda f: FEATURE_HINTS.get(f, "")
templates.env.filters["days_left"] = lambda d: (d if d.tzinfo else d.replace(tzinfo=timezone.utc)) - datetime.now(timezone.utc)
STATIC = Path(__file__).parent / "static"


def register(app: FastAPI, issue, supersede, get_gateway) -> None:
    """`issue(db, request, admin, user, device_code, features, days)` and
    `supersede(db, request, admin, old, device_code, days, action)` are the functions the JSON API uses."""
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    def session(request: Request):
        """(db, admin, csrf) for a signed-in browser, or None. The caller closes db."""
        data = security.read_session(request.cookies.get(security.COOKIE))
        if not data:
            return None
        db = SessionLocal()
        admin = db.get(AdminUser, data["a"])
        if not security.session_valid(admin, data):
            db.close()
            return None
        return db, admin, data["c"]

    def page(request: Request, name: str, ctx: dict, status: int = 200):
        db, admin, csrf = ctx.pop("_s")
        try:
            org = db.get(Org, admin.org_id) if admin.org_id else None
            onprem = app.state.mode == "onprem"
            base = {"admin": admin, "csrf": csrf, "is_super": admin.org_id is None, "is_owner": admin.org_id is not None and admin.role == "owner",
                    "my_org": org, "call_form_on": call_form_enabled(admin.org_id), "st": service.org_state(db, org) if org else None, "onprem": onprem,
                    "cloud": db.get(CloudLink, 1) if onprem else None}
            return templates.TemplateResponse(request, name, {**base, **ctx}, status_code=status)
        finally:
            db.close()

    def need(request: Request, csrf_field: str | None = None, allow_change: bool = False):
        """Signed-in session, and for form posts the matching CSRF token; else None (caller redirects to /login)."""
        s = session(request)
        if s is None:
            return None
        if csrf_field is not None and not hmac.compare_digest(csrf_field, s[2]):
            s[0].close()
            raise HTTPException(403, "Missing or wrong CSRF token.")
        return s

    def go(path: str, msg: str = "", **q):
        qs = "&".join(f"{k}={quote(str(v))}" for k, v in q.items() if v != "")
        if msg:
            qs = f"msg={quote(msg)}" + ("&" + qs if qs else "")
        return RedirectResponse(path + ("?" + qs if qs else ""), status_code=303)

    def login_redirect():
        return RedirectResponse("/login", status_code=303)

    def same_name(db, org_id: str, name: str, but: str | None = None) -> str:
        """A warning when another person of the organisation already has this name (still allowed: two people can share
        a name), else "". Lists and filters show names only, so the admin should tell them apart."""
        n = db.scalar(select(func.count()).select_from(User).where(User.org_id == org_id, func.lower(User.name) == name.strip().lower(),
                                                                   User.id != (but or ""))) or 0
        if not n:
            return ""
        return (f"{'Another person is' if n == 1 else f'{n} other people are'} already called {name.strip()}. "
                "Add an email or employee ID so you can tell them apart in lists.")

    def gate(s):
        """After sign-in: a person with a temporary password may only change it."""
        if s[1].must_change_password:
            s[0].close()
            return RedirectResponse("/password", status_code=303)
        return None

    def audit(db, request, admin, action, target_type="", target_id="", org_id=None, **detail):
        db.add(AuditLog(admin_id=admin.id if admin else None, org_id=org_id or (admin.org_id if admin else None), action=action,
                        target_type=target_type, target_id=target_id, detail=detail, ip=security.client_ip(request)))
        db.commit()

    def scoped(q, admin, col):
        return q if admin.org_id is None else q.where(col == admin.org_id)

    def deny(db, text):
        db.close()
        raise HTTPException(403, text)

    # ---- sign in ------------------------------------------------------------------------------------------
    def login_ctx(**ctx) -> dict:
        """The sign-in page's text; on an Admin Server also the organisation's name (only its name, nothing about its agents)."""
        ctx.setdefault("error", "")
        ctx.setdefault("msg", "")
        ctx["onprem"] = app.state.mode == "onprem"
        ctx["year"] = datetime.now(timezone.utc).year
        ctx["org_name"] = ""
        if ctx["onprem"]:
            db = SessionLocal()
            try:
                ctx["org_name"] = db.scalar(select(Org.name).order_by(Org.created_at).limit(1)) or ""
            finally:
                db.close()
        return ctx

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request, msg: str = ""):
        return templates.TemplateResponse(request, "login.html", login_ctx(msg=msg))

    @app.post("/login")
    def login_submit(request: Request, email: str = Form(...), password: str = Form(...), remember: str = Form("")):
        db = SessionLocal()
        try:
            admin = db.scalar(select(AdminUser).where(AdminUser.email == email.strip().lower()))

            def fail(text="Wrong email or password.", code=401):
                return templates.TemplateResponse(request, "login.html", login_ctx(error=text), status_code=code)

            ip = security.client_ip(request)
            if security.ip_blocked(ip):
                return fail("Too many wrong attempts from this network. Try again in 15 minutes.", 429)
            if not admin or not admin.active:
                security.ip_failed(ip)
                return fail()
            if security.is_locked(admin):
                return fail("Too many wrong attempts. Try again later.", 429)
            if not security.credentials_ok(admin, password):
                security.ip_failed(ip)
                security.register_failure(db, admin)
                audit(db, request, admin, "login_failed")
                return fail()
            if admin.org_id and db.get(Org, admin.org_id).status != "active":
                return fail("This organisation is switched off. Contact ClearSpeak support.", 403)
            admin.failed_logins = 0
            db.commit()
            keep = bool(remember) and not admin.must_change_password
            cookie, _ = security.make_session(admin, remember=keep)
            resp = RedirectResponse("/password" if admin.must_change_password else "/", status_code=303)
            resp.set_cookie(security.COOKIE, cookie, httponly=True, samesite="strict", secure=settings.cookie_secure, max_age=security.session_seconds(keep))
            audit(db, request, admin, "login")
            return resp
        finally:
            db.close()

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        s = need(request, csrf)
        if s:
            db, admin, _ = s
            try:
                security.end_sessions(admin)  # a copied cookie stops working too
                db.commit()
                audit(db, request, admin, "logout")
            finally:
                db.close()
        resp = login_redirect()
        resp.delete_cookie(security.COOKIE)
        return resp

    @app.get("/password", response_class=HTMLResponse)
    def password_form(request: Request, msg: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        return page(request, "password.html", {"_s": s, "msg": msg, "error": error, "forced": s[1].must_change_password})

    @app.post("/password")
    def password_change(request: Request, csrf: str = Form(""), current: str = Form(...), new: str = Form(...), again: str = Form(...),
                        back: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        # The Settings page asks for the answer to come back to it; no other address is followed (no open redirect).
        home = "/settings" if back == "/settings" and not admin.must_change_password else ""

        def fail(text):
            return go(home, error=text, tab="account") if home else go("/password", error=text)

        try:
            if not security.check_password(admin.password_hash, current):
                return fail("The current password is wrong.")
            if new != again:
                return fail("The two new passwords differ.")
            if len(new) < 12:
                return fail("Use at least 12 characters.")
            if new == current:
                return fail("Choose a password you have not used before.")
            admin.password_hash = security.hash_password(new)
            admin.must_change_password = False
            security.end_sessions(admin)  # signed out everywhere else
            db.commit()
            audit(db, request, admin, "password_change")
            done = "Password changed. Other devices are signed out."
            resp = go(home, done, tab="account") if home else go("/", done)
            cookie, _ = security.make_session(admin)  # this browser stays signed in
            resp.set_cookie(security.COOKIE, cookie, httponly=True, samesite="strict", secure=settings.cookie_secure, max_age=settings.session_hours * 3600)
            return resp
        finally:
            db.close()

    # ---- account ----------------------------------------------------------------------------------------
    @app.get("/security", response_class=HTMLResponse)
    def security_page(request: Request, msg: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        if app.state.mode == "onprem" and s[1].org_id is not None:
            s[0].close()  # on an Admin Server the account is part of Settings
            return go("/settings", msg, error=error, tab="account")
        return page(request, "security.html", {"_s": s, "msg": msg, "error": error})

    # ---- dashboard ----------------------------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request, msg: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        if app.state.mode == "onprem" and admin.org_id is not None and getattr(app.state, "ui2_overview", None):
            return app.state.ui2_overview(request, s, msg)  # Admin Server: the new Overview (licsrv/ui2/overview.py)
        now = datetime.now(timezone.utc)
        users = db.scalar(scoped(select(func.count()).select_from(User).where(User.active.is_(True)), admin, User.org_id))
        active = db.scalar(scoped(select(func.count()).select_from(License).where(License.status == "active"), admin, License.org_id))
        soon = db.scalars(scoped(select(License).where(License.status == "active", License.expires_at <= now + timedelta(days=30)), admin, License.org_id)
                          .order_by(License.expires_at)).all()
        names = {u.id: u.name for u in db.scalars(scoped(select(User), admin, User.org_id))}
        platform = None
        if admin.org_id is None:
            platform = {
                "orgs": db.scalar(select(func.count()).select_from(Org)),
                "paid_orgs": db.scalar(select(func.count()).select_from(Org).where(Org.paid_until > now)),
                "revenue": db.scalar(select(func.coalesce(func.sum(Payment.amount_paise), 0)).where(Payment.status == "paid")),
            }
        return page(request, "dashboard.html", {"_s": s, "active": active, "users": users, "soon": soon, "names": names, "platform": platform, "msg": msg})

    # ---- organisations (super admin) ----------------------------------------------------------------------
    def only_super(s):
        if s[1].org_id is not None:
            deny(s[0], "Only ClearSpeak staff can manage organisations.")

    def orgs_view(request: Request, s, msg: str = "", error: str = "", form: dict | None = None, step: int = 0, status: int = 200):
        db = s[0]
        rows = db.scalars(select(Org).order_by(Org.name)).all()
        info = {o.id: service.org_state(db, o) for o in rows}
        owners = {o.id: db.scalar(select(AdminUser).where(AdminUser.org_id == o.id, AdminUser.role == "owner")) for o in rows}
        return page(request, "orgs.html", {"_s": s, "orgs": rows, "info": info, "owners": owners, "msg": msg, "error": error, "features": tokens.FEATURES,
                                           "form": form, "step": step, "price_paise": settings.seat_price_paise, "max_seats": settings.max_seats}, status)

    @app.get("/orgs", response_class=HTMLResponse)
    def orgs_page(request: Request, msg: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        only_super(s)
        return orgs_view(request, s, msg)

    @app.post("/orgs", response_class=HTMLResponse)
    def orgs_create(request: Request, csrf: str = Form(""), name: str = Form(...), owner_name: str = Form(...), owner_email: str = Form(...),
                    seats: int = Form(0), days: int = Form(0), features: list[str] = Form(default=[])):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        only_super(s)
        db, admin, _ = s
        try:
            org, owner, temp = service.create_org_with_owner(db, name, owner_name, owner_email, seats, days, features)
        except HTTPException as e:
            db.rollback()
            text = str(e.detail)
            # Reopen the side panel on the step the problem is in, with what was typed.
            step = 0 if "organisation" in text.lower() else 1 if ("email" in text.lower() or "owner" in text.lower() or "sign-in" in text) else 2
            form = {"name": name, "owner_name": owner_name, "owner_email": owner_email, "seats": seats, "days": days, "features": features}
            return orgs_view(request, s, error=text, form=form, step=step, status=e.status_code)
        audit(db, request, admin, "org_create", "org", org.id, org_id=org.id, owner=owner.email, seats=seats, days=days)
        return page(request, "credentials.html", {"_s": s, "who": owner, "org": org, "temp": temp, "back": "/orgs", "login_url": settings.public_url + "/login"})

    @app.get("/orgs/{org_id}", response_class=HTMLResponse)
    def org_page(org_id: str, request: Request, msg: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        only_super(s)
        db = s[0]
        org = db.get(Org, org_id)
        if not org:
            deny(db, "No such organisation.")
        team = db.scalars(select(AdminUser).where(AdminUser.org_id == org.id).order_by(AdminUser.role.desc(), AdminUser.email)).all()
        pays = db.scalars(select(Payment).where(Payment.org_id == org.id).order_by(Payment.created_at.desc()).limit(50)).all()
        deps = db.scalars(select(Deployment).where(Deployment.org_id == org.id).order_by(Deployment.activated_at.desc())).all()
        return page(request, "org.html", {"_s": s, "org": org, "o_st": service.org_state(db, org), "team": team, "pays": pays, "features": tokens.FEATURES,
                                          "deployments": deps, "now": datetime.now(timezone.utc), "msg": msg, "error": error})

    @app.post("/orgs/{org_id}/entitlements")
    def org_entitlements(org_id: str, request: Request, csrf: str = Form(""), seats: int = Form(...), days_from_now: str = Form(""),
                         features: list[str] = Form(default=[]), price_rupees: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        only_super(s)
        db, admin, _ = s
        try:
            org = db.get(Org, org_id)
            if not org:
                raise HTTPException(404, "No such organisation.")
            price = int(round(float(price_rupees) * 100)) if price_rupees.strip() else None
            service.set_entitlements(org, seats, int(days_from_now) if days_from_now.strip() else None, features, price)
            db.commit()
            audit(db, request, admin, "org_entitlements", "org", org.id, org_id=org.id, seats=seats, features=org.features)
            return go(f"/orgs/{org_id}", "Saved.")
        except (HTTPException, ValueError) as e:
            return go(f"/orgs/{org_id}", error=str(getattr(e, "detail", "Check the numbers.")))
        finally:
            db.close()

    @app.post("/orgs/{org_id}/status")
    def org_status(org_id: str, request: Request, csrf: str = Form(""), status: str = Form(...)):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        only_super(s)
        db, admin, _ = s
        try:
            org = db.get(Org, org_id)
            if not org or status not in ("active", "suspended"):
                raise HTTPException(404, "No such organisation.")
            org.status = status
            db.commit()
            audit(db, request, admin, "org_status", "org", org.id, org_id=org.id, status=status)
            return go(f"/orgs/{org_id}", "Switched on." if status == "active" else "Switched off.")
        finally:
            db.close()

    # ---- ClearNAI staff (super admins) -----------------------------------------------------------------
    @app.get("/staff", response_class=HTMLResponse)
    def staff_page(request: Request, msg: str = "", error: str = "", add: str = "", name: str = "", email: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        only_super(s)
        rows = s[0].scalars(select(AdminUser).where(AdminUser.org_id.is_(None)).order_by(AdminUser.email)).all()
        return page(request, "staff.html", {"_s": s, "staff": rows, "msg": msg, "error": error, "add_open": add == "1", "fv": {"name": name, "email": email}})

    @app.post("/staff", response_class=HTMLResponse)
    def staff_add(request: Request, csrf: str = Form(""), name: str = Form(...), email: str = Form(...)):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        only_super(s)
        db, admin, _ = s
        try:
            a, temp = service.create_staff(db, name, email)
        except HTTPException as e:
            db.close()
            return go("/staff", error=str(e.detail), add="1", name=name, email=email)
        audit(db, request, admin, "staff_create", "admin", a.id, email=a.email)
        return page(request, "credentials.html", {"_s": s, "who": a, "org": None, "temp": temp, "back": "/staff", "login_url": settings.public_url + "/login"})

    @app.post("/staff/{admin_id}/toggle")
    def staff_toggle(admin_id: str, request: Request, csrf: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        only_super(s)
        db, admin, _ = s
        try:
            t = db.get(AdminUser, admin_id)
            if not t or t.org_id is not None or t.id == admin.id:
                return go("/staff", error="You cannot switch yourself off.")
            t.active = not t.active
            security.end_sessions(t)
            db.commit()
            audit(db, request, admin, "staff_toggle", "admin", t.id, active=t.active)
            return go("/staff", "Updated.")
        finally:
            db.close()

    @app.post("/staff/{admin_id}/reset", response_class=HTMLResponse)
    def staff_reset(admin_id: str, request: Request, csrf: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        only_super(s)
        db, admin, _ = s
        t = db.get(AdminUser, admin_id)
        if not t or t.org_id is not None or t.id == admin.id:
            return go("/staff", error="Change your own password on the Account page.")
        temp = service.reset_password(db, t)
        audit(db, request, admin, "staff_password_reset", "admin", t.id)
        return page(request, "credentials.html", {"_s": s, "who": t, "org": None, "temp": temp, "back": "/staff", "login_url": settings.public_url + "/login"})

    # ---- team (owner / super) -----------------------------------------------------------------------------
    def team_home(admin) -> str:
        """Where the team pages lead back to: Admins and teams on an Admin Server, else Team."""
        return "/teams" if app.state.mode == "onprem" and admin.org_id is not None else "/team"

    def team_org(s, org_id: str):
        db, admin, _ = s
        oid = admin.org_id or org_id
        org = db.get(Org, oid) if oid else None
        if not org:
            deny(db, "Choose an organisation.")
        security.scope_org(admin, org.id)
        if admin.org_id is not None and admin.role != "owner":
            deny(db, "Only the organisation owner can manage the team.")
        return org

    @app.get("/team", response_class=HTMLResponse)
    def team_page(request: Request, org_id: str = "", msg: str = "", error: str = "", add: str = "", name: str = "", email: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        org = team_org(s, org_id)
        if app.state.mode == "onprem" and s[1].org_id is not None:
            s[0].close()  # on an Admin Server the owner's admins are on Admins and teams
            return go("/teams", msg, error=error, invite=add, name=name, email=email)
        rows = s[0].scalars(select(AdminUser).where(AdminUser.org_id == org.id).order_by(AdminUser.role.desc(), AdminUser.email)).all()
        return page(request, "team.html", {"_s": s, "org": org, "team": rows, "msg": msg, "error": error, "add_open": add == "1", "fv": {"name": name, "email": email}})

    @app.post("/team", response_class=HTMLResponse)
    def team_add(request: Request, csrf: str = Form(""), org_id: str = Form(""), name: str = Form(...), email: str = Form(...)):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        org = team_org(s, org_id)
        db, admin, _ = s
        try:
            a, temp = service.create_org_admin(db, org, name, email)
        except HTTPException as e:
            db.close()
            return go("/team", error=str(e.detail), org_id=org_id, add="1", name=name, email=email)
        audit(db, request, admin, "admin_create", "admin", a.id, org_id=org.id, email=a.email)
        return page(request, "credentials.html", {"_s": s, "who": a, "org": org, "temp": temp, "back": team_home(admin) + (f"?org_id={org.id}" if admin.org_id is None else ""),
                                                  "login_url": settings.public_url + "/login"})

    def team_target(s, admin_id: str) -> AdminUser:
        db, admin, _ = s
        target = db.get(AdminUser, admin_id)
        if not target or target.org_id is None:
            deny(db, "No such person.")
        security.scope_org(admin, target.org_id)
        if admin.org_id is not None and admin.role != "owner":
            deny(db, "Only the organisation owner can manage the team.")
        return target

    @app.post("/team/{admin_id}/reset", response_class=HTMLResponse)
    def team_reset(admin_id: str, request: Request, csrf: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        target = team_target(s, admin_id)
        db, admin, _ = s
        if target.id == admin.id:
            return go("/password", error="Change your own password here.")
        temp = service.reset_password(db, target)
        audit(db, request, admin, "admin_password_reset", "admin", target.id, org_id=target.org_id)
        return page(request, "credentials.html", {"_s": s, "who": target, "org": db.get(Org, target.org_id), "temp": temp, "back": team_home(admin),
                                                  "login_url": settings.public_url + "/login"})

    @app.post("/team/{admin_id}/toggle")
    def team_toggle(admin_id: str, request: Request, csrf: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        target = team_target(s, admin_id)
        db, admin, _ = s
        try:
            if target.id == admin.id or target.role == "owner":
                return go(team_home(admin), error="The owner cannot be switched off here.", org_id=target.org_id if admin.org_id is None else "")
            target.active = not target.active
            security.end_sessions(target)
            db.commit()
            audit(db, request, admin, "admin_toggle", "admin", target.id, org_id=target.org_id, active=target.active)
            return go(team_home(admin), "Switched on." if target.active else "Switched off. They can no longer sign in.",
                      org_id=target.org_id if admin.org_id is None else "")
        finally:
            db.close()

    # ---- billing (owner) ----------------------------------------------------------------------------------
    def owner_only(s):
        if s[1].org_id is None or s[1].role != "owner":
            deny(s[0], "Billing is for the organisation owner.")

    @app.get("/billing", response_class=HTMLResponse)
    def billing_page(request: Request, msg: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        owner_only(s)
        db, admin, _ = s
        if app.state.mode == "onprem":
            db.close()
            return go("/plan")  # an Admin Server's plan comes from ClearSpeak Cloud, not from payments here
        pays = db.scalars(select(Payment).where(Payment.org_id == admin.org_id).order_by(Payment.created_at.desc()).limit(50)).all()
        return page(request, "billing.html", {"_s": s, "pays": pays, "msg": msg, "error": error, "months_max": settings.max_months,
                                              "mock": settings.payment_provider == "mock"})

    @app.post("/billing/checkout", response_class=HTMLResponse)
    def billing_checkout(request: Request, csrf: str = Form(""), kind: str = Form("renew"), seats: int = Form(...), months: int = Form(1)):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        owner_only(s)
        db, admin, _ = s
        try:
            gw = get_gateway()
            p = billing.start(db, gw, db.get(Org, admin.org_id), admin, kind, seats, months)
        except HTTPException as e:
            db.close()
            return go("/billing", error=str(e.detail))
        audit(db, request, admin, "payment_start", "payment", p.id, amount=p.amount_paise, kind=p.kind)
        extra = {}
        if gw.name == "mock":
            pid = "mock_pay_" + p.id[:8]
            extra = {"mock_payment_id": pid, "mock_signature": gw.sign(p.provider_order_id, pid)}
        return page(request, "checkout.html", {"_s": s, "p": p, "key_id": settings.razorpay_key_id, "provider": gw.name, **extra})

    @app.post("/billing/verify")
    def billing_verify(request: Request, csrf: str = Form(""), order_id: str = Form(...), payment_id: str = Form(...), signature: str = Form(...)):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        owner_only(s)
        db, admin, _ = s
        try:
            p = billing.confirm_from_browser(db, get_gateway(), order_id, payment_id, signature, admin.org_id)
            audit(db, request, admin, "payment_paid", "payment", p.id, amount=p.amount_paise)
            return go("/billing", "Payment received. Your plan is updated.")
        except HTTPException as e:
            return go("/billing", error=str(e.detail))
        finally:
            db.close()

    @app.get("/billing/{payment_id}/receipt", response_class=HTMLResponse)
    def receipt(payment_id: str, request: Request):
        s = need(request)
        if not s:
            return login_redirect()
        db, admin, _ = s
        p = db.get(Payment, payment_id)
        if not p or p.status != "paid":
            deny(db, "No such receipt.")
        security.scope_org(admin, p.org_id)
        return page(request, "receipt.html", {"_s": s, "p": p, "org": db.get(Org, p.org_id)})

    # ---- users --------------------------------------------------------------------------------------------
    @app.get("/users", response_class=HTMLResponse)
    def users_page(request: Request, msg: str = "", error: str = "", warn: str = "", add: str = "", name: str = "", email: str = "", employee_id: str = "", org_id: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        if app.state.mode == "onprem" and admin.org_id is not None:
            # On an Admin Server the People list is the Agents page (it has the same Add person panel and messages).
            db.close()
            return RedirectResponse("/agents" + ("?" + request.url.query if request.url.query else ""), status_code=303)
        rows = db.scalars(scoped(select(User), admin, User.org_id).order_by(User.name)).all()
        orgs = db.scalars(scoped(select(Org), admin, Org.id).order_by(Org.name)).all()
        return page(request, "users.html", {"_s": s, "users": rows, "orgs": orgs, "org_names": {o.id: o.name for o in orgs}, "msg": msg, "error": error, "warn": warn,
                                            "add_open": add == "1", "fv": {"name": name, "email": email, "employee_id": employee_id, "org_id": org_id}})

    @app.post("/users")
    def users_create(request: Request, csrf: str = Form(""), name: str = Form(...), email: str = Form(""), employee_id: str = Form(""), org_id: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        try:
            oid = admin.org_id or org_id
            back = {"add": "1", "name": name, "email": email, "employee_id": employee_id, "org_id": org_id}
            if not oid or not db.get(Org, oid):
                return go("/users", error="Choose an organisation.", **back)
            security.scope_org(admin, oid)
            if not name.strip():
                return go("/users", error="Enter a name.", **back)
            warn = same_name(db, oid, name)
            u = User(org_id=oid, name=name.strip(), email=email.strip().lower(), employee_id=employee_id.strip())
            db.add(u)
            db.commit()
            audit(db, request, admin, "user_create", "user", u.id)
            return go("/users", f"{u.name} added. Next, issue them a license.", warn=warn)
        finally:
            db.close()

    @app.post("/users/{user_id}/deactivate")
    def users_deactivate(user_id: str, request: Request, csrf: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        try:
            u = db.get(User, user_id)
            if not u:
                raise HTTPException(404, "No such user.")
            security.scope_org(admin, u.org_id)
            u.active = False
            n = 0
            for lic in db.scalars(select(License).where(License.user_id == u.id, License.status == "active")):
                lic.status, lic.revoked_reason = "revoked", "user switched off"
                n += 1
            db.commit()
            audit(db, request, admin, "user_deactivate", "user", u.id, revoked_licenses=n)
            return go("/users", "User switched off. Their seat is free again.")
        finally:
            db.close()

    # ---- licenses -----------------------------------------------------------------------------------------
    @app.get("/licenses", response_class=HTMLResponse)
    def licenses_page(request: Request, status: str = "", msg: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        q = scoped(select(License), admin, License.org_id)
        if status:
            q = q.where(License.status == status)
        rows = db.scalars(q.order_by(License.expires_at)).all()
        names = {u.id: u.name for u in db.scalars(scoped(select(User), admin, User.org_id))}
        allowed = tokens.FEATURES
        if admin.org_id:
            allowed = [f for f in tokens.FEATURES if f in (db.get(Org, admin.org_id).features or [])]
        return page(request, "licenses.html", {"_s": s, "licenses": rows, "names": names, "status": status, "msg": msg, "error": error, "features": allowed})

    @app.get("/licenses/new", response_class=HTMLResponse)
    def license_new(request: Request, user_id: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        users = db.scalars(scoped(select(User).where(User.active.is_(True)), admin, User.org_id).order_by(User.name)).all()
        allowed = tokens.FEATURES
        if admin.org_id:
            allowed = [f for f in tokens.FEATURES if f in (db.get(Org, admin.org_id).features or [])]
        orgs = db.scalars(scoped(select(Org), admin, Org.id).order_by(Org.name)).all()
        return page(request, "issue.html", {"_s": s, "users": users, "orgs": orgs, "features": allowed, "user_id": user_id, "error": error,
                                            "min_days": settings.min_days, "max_days": settings.max_days})

    @app.post("/licenses/new", response_class=HTMLResponse)
    def license_issue(request: Request, csrf: str = Form(""), user_id: str = Form(""), device_code: str = Form(...), days: int = Form(90),
                      features: list[str] = Form(default=[]), new_name: str = Form(""), new_email: str = Form(""), new_employee_id: str = Form(""),
                      org_id: str = Form("")):
        """Issues a license for an existing person, or creates the person and the license in one step (`user_id` empty)."""
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        created, warn = None, ""
        try:
            if user_id:
                user = db.get(User, user_id)
                if not user:
                    raise HTTPException(404, "No such user.")
            else:
                oid = admin.org_id or org_id
                if not oid or not db.get(Org, oid):
                    raise HTTPException(422, "Choose an organisation.")
                if not new_name.strip():
                    raise HTTPException(422, "Choose a person, or enter the new person's name.")
                security.scope_org(admin, oid)
                warn = same_name(db, oid, new_name)
                user = created = User(org_id=oid, name=new_name.strip(), email=new_email.strip().lower(), employee_id=new_employee_id.strip())
                db.add(user)
                db.flush()
            security.scope_org(admin, user.org_id)
            lic = issue(db, request, admin, user, device_code, features, days)
            if created is not None:
                audit(db, request, admin, "user_create", "user", user.id, org_id=user.org_id)
            audit(db, request, admin, "license_issue", "license", lic.id, org_id=user.org_id, user_id=user.id, days=days, features=lic.features)
        except HTTPException as e:
            db.rollback()
            db.close()
            return go("/licenses/new", error=str(e.detail), user_id=user_id)
        return page(request, "issued.html", {"_s": s, "lic": lic, "user": user, "requested_days": days, "same_name": warn})

    @app.get("/licenses/{license_id}/file", response_class=PlainTextResponse)
    def license_file(license_id: str, request: Request):
        s = need(request)
        if not s:
            return login_redirect()
        db, admin, _ = s
        try:
            lic = db.get(License, license_id)
            if not lic:
                raise HTTPException(404, "No such license.")
            security.scope_org(admin, lic.org_id)
            audit(db, request, admin, "license_download", "license", lic.id, org_id=lic.org_id)
            return PlainTextResponse(lic.token + "\n", headers={"Content-Disposition": f'attachment; filename="clearnai-{lic.id[:8]}.lic"'})
        finally:
            db.close()

    @app.post("/licenses/{license_id}/renew", response_class=HTMLResponse)
    def license_renew(license_id: str, request: Request, csrf: str = Form(""), days: int = Form(90)):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        old = db.get(License, license_id)
        try:
            if not old:
                raise HTTPException(404, "No such license.")
            security.scope_org(admin, old.org_id)
            new = supersede(db, request, admin, old, old.device_code, days, "license_renew")
        except HTTPException as e:
            db.close()
            return go("/licenses", str(e.detail))
        return page(request, "issued.html", {"_s": s, "lic": new, "user": db.get(User, new.user_id)})

    @app.post("/licenses/{license_id}/change", response_class=HTMLResponse)
    def license_change(license_id: str, request: Request, csrf: str = Form(""), days: int = Form(90), features: list[str] = Form(default=[])):
        """Same PC, different features or days: makes a new license that replaces the old one."""
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        old = db.get(License, license_id)
        try:
            if not old:
                raise HTTPException(404, "No such license.")
            security.scope_org(admin, old.org_id)
            new = supersede(db, request, admin, old, old.device_code, days, "license_change", sorted(set(features)))
        except HTTPException as e:
            db.close()
            return go("/licenses", str(e.detail))
        return page(request, "issued.html", {"_s": s, "lic": new, "user": db.get(User, new.user_id), "changed": True})

    @app.post("/licenses/{license_id}/replace-device", response_class=HTMLResponse)
    def license_replace_device(license_id: str, request: Request, csrf: str = Form(""), device_code: str = Form("")):
        """The person moved to another PC: a license for the new Device Code replaces the old one, with the days it had left."""
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        old = db.get(License, license_id)
        try:
            if not old:
                raise HTTPException(404, "No such license.")
            security.scope_org(admin, old.org_id)
            remaining = max(1, int((service.aware(old.expires_at) - datetime.now(timezone.utc)).total_seconds() // 86400))
            new = supersede(db, request, admin, old, device_code, remaining, "license_replace_device")
        except HTTPException as e:
            db.close()
            return go("/licenses", error=str(e.detail))
        return page(request, "issued.html", {"_s": s, "lic": new, "user": db.get(User, new.user_id), "moved": True})

    @app.post("/licenses/{license_id}/revoke")
    def license_revoke(license_id: str, request: Request, csrf: str = Form(""), reason: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        try:
            lic = db.get(License, license_id)
            if not lic:
                raise HTTPException(404, "No such license.")
            security.scope_org(admin, lic.org_id)
            if lic.status != "active":
                return go("/licenses", f"That license is {lic.status}.")
            lic.status, lic.revoked_reason = "revoked", reason[:300]
            db.commit()
            audit(db, request, admin, "license_revoke", "license", lic.id, org_id=lic.org_id, reason=reason[:300])
            return go("/licenses", "License revoked. The seat is free again.")
        finally:
            db.close()

    # ---- online activation and devices -------------------------------------------------------------------
    @app.get("/activate", response_class=HTMLResponse)
    def activate_form(request: Request, user_id: str = "", error: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        users = db.scalars(scoped(select(User).where(User.active.is_(True)), admin, User.org_id).order_by(User.name)).all()
        allowed = tokens.FEATURES
        if admin.org_id:
            allowed = [f for f in tokens.FEATURES if f in (db.get(Org, admin.org_id).features or [])]
        orgs = db.scalars(scoped(select(Org), admin, Org.id).order_by(Org.name)).all()
        return page(request, "activate.html", {"_s": s, "users": users, "orgs": orgs, "features": allowed, "user_id": user_id, "error": error,
                                               "min_days": settings.min_days, "max_days": settings.max_days, "hours": settings.activation_code_hours})

    @app.post("/activate", response_class=HTMLResponse)
    def activate_create(request: Request, csrf: str = Form(""), user_id: str = Form(""), days: int = Form(90), features: list[str] = Form(default=[]),
                        valid_hours: int = Form(0), new_name: str = Form(""), new_email: str = Form(""), new_employee_id: str = Form(""),
                        org_id: str = Form("")):
        """A one-time activation code for an existing person, or for a new person created in the same step."""
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        try:
            created, warn = False, ""
            if user_id:
                user = db.get(User, user_id)
                if not user:
                    raise HTTPException(404, "No such user.")
            else:
                oid = admin.org_id or org_id
                if not oid or not db.get(Org, oid):
                    raise HTTPException(422, "Choose an organisation.")
                if not new_name.strip():
                    raise HTTPException(422, "Choose a person, or enter the new person's name.")
                security.scope_org(admin, oid)
                warn = same_name(db, oid, new_name)
                user = User(org_id=oid, name=new_name.strip(), email=new_email.strip().lower(), employee_id=new_employee_id.strip())
                db.add(user)
                db.flush()
                created = True
            security.scope_org(admin, user.org_id)
            row, code = agent_api.create_code(db, admin, user, features, days, valid_hours or None)
            db.flush()
            if created:
                db.add(AuditLog(admin_id=admin.id, org_id=user.org_id, action="user_create", target_type="user", target_id=user.id, detail={},
                                ip=security.client_ip(request)))
            audit(db, request, admin, "activation_code_create", "activation_code", row.id, org_id=user.org_id, user_id=user.id, days=days)
        except HTTPException as e:
            db.rollback()
            db.close()
            return go("/activate", error=str(e.detail), user_id=user_id)
        return page(request, "activation_code.html", {"_s": s, "code": code, "row": row, "user": user, "same_name": warn})

    @app.get("/devices", response_class=HTMLResponse)
    def devices_page(request: Request, msg: str = "", error: str = "", show: str = ""):
        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        rows = [agent_api.device_out(db, d) for d in db.scalars(scoped(select(Device), admin, Device.org_id).order_by(Device.activated_at.desc()))]
        counts = {"all": len(rows), "online": sum(1 for d in rows if d["online"] and d["status"] == "active"),
                  "offline": sum(1 for d in rows if not d["online"] and d["status"] == "active"),
                  "revoked": sum(1 for d in rows if d["status"] != "active")}
        if show == "online":
            rows = [d for d in rows if d["online"] and d["status"] == "active"]
        elif show == "offline":
            rows = [d for d in rows if not d["online"] and d["status"] == "active"]
        elif show == "revoked":
            rows = [d for d in rows if d["status"] != "active"]
        for d in rows:
            for k in ("activated_at", "last_seen_at", "license_end"):
                d[k] = datetime.fromisoformat(d[k]) if d[k] else None
        org = db.get(Org, admin.org_id) if admin.org_id else None
        return page(request, "devices.html", {"_s": s, "devices": rows, "counts": counts, "show": show, "msg": msg, "error": error, "org": org,
                                              "checkin_hours": settings.agent_checkin_hours})

    @app.post("/devices/{device_id}/revoke")
    def devices_revoke(device_id: str, request: Request, csrf: str = Form(""), reason: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        try:
            dev = db.get(Device, device_id)
            if not dev:
                raise HTTPException(404, "No such device.")
            security.scope_org(admin, dev.org_id)
            agent_api.revoke_device(db, dev, reason[:300])
            db.commit()
            audit(db, request, admin, "device_revoke", "device", dev.id, org_id=dev.org_id, reason=reason[:300])
            return go("/devices", "PC revoked. ClearSpeak on it stops at its next check-in, and the seat is free again.")
        finally:
            db.close()

    @app.post("/orgs/{org_id}/agent-settings")
    def org_agent_settings(org_id: str, request: Request, csrf: str = Form(""), grace_days: int = Form(3), message: str = Form("")):
        s = need(request, csrf)
        if not s:
            return login_redirect()
        db, admin, _ = s
        back = f"/orgs/{org_id}" if admin.org_id is None else "/devices"
        try:
            org = db.get(Org, org_id)
            if not org:
                raise HTTPException(404, "No such organisation.")
            security.scope_org(admin, org_id)
            service.require_owner(admin)
            agent_api.set_agent_settings(org, grace_days, message)
            db.commit()
            audit(db, request, admin, "org_agent_settings", "org", org.id, org_id=org.id, grace_days=org.grace_days, message=org.agent_message)
            return go(back, "Saved. PCs get it at their next check-in.")
        except HTTPException as e:
            return go(back, error=str(e.detail))
        finally:
            db.close()

    # ---- audit --------------------------------------------------------------------------------------------
    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, q: str = "", by: str = "", kind: str = "", days: int = 7, p: int = 1, export: int = 0,
                   from_date: str = Query("", alias="from"), to_date: str = Query("", alias="to")):
        """Filters: q = person, agent or action; by = who did it; kind = a group of actions; days (0 = all) or a from/to date range
        (whole days in the site's time zone, both ends included) from the date picker; p = page of 100."""
        from .ui2 import auditlog

        s = need(request)
        if not s:
            return login_redirect()
        if (r := gate(s)) is not None:
            return r
        db, admin, _ = s
        if admin.org_id is not None and admin.role != "owner":
            deny(db, "Only the owner or ClearSpeak staff can read the audit log.")
        flt = [] if admin.org_id is None else [AuditLog.org_id == admin.org_id]
        if by:
            flt.append(AuditLog.admin_id == by)
        if kind in auditlog.KINDS:
            flt.append(auditlog.kind_filter(kind))
        custom = None
        if from_date or to_date:  # whole days in the site's time zone, both ends included
            from .ui2 import common

            d0, d1, _, custom, _ = common.period(366, from_date, to_date)
            if custom:
                flt += [AuditLog.ts >= common.midnight(d0).astimezone(timezone.utc),
                        AuditLog.ts < common.midnight(d1 + timedelta(days=1)).astimezone(timezone.utc)]
        if custom is None and days > 0:
            flt.append(AuditLog.ts >= datetime.now(timezone.utc) - timedelta(days=days))
        if q.strip():
            flt.append(auditlog.search_filter(db, q[:100], admin.org_id))
        base = select(AuditLog).where(*flt).order_by(AuditLog.id.desc())
        if export:
            try:
                out = [["time_utc", "who", "action", "target_type", "target_id", "detail", "ip"]]
                rows = db.scalars(base.limit(20000)).all()
                ids = {r.admin_id for r in rows if r.admin_id}
                who = {a.id: a.email for a in db.scalars(select(AdminUser).where(AdminUser.id.in_(ids)))} if ids else {}
                out += [[r.ts.strftime("%Y-%m-%d %H:%M:%S"), who.get(r.admin_id, "system"), r.action, r.target_type, r.target_id, r.detail, r.ip] for r in rows]
                audit(db, request, admin, "audit_export", rows=len(rows))
            finally:
                db.close()
            import csv
            import io

            buf = io.StringIO()
            csv.writer(buf).writerows(out)
            return PlainTextResponse(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="clearspeak-audit-log.csv"'})
        p = max(1, p)
        rows = db.scalars(base.offset((p - 1) * 100).limit(101)).all()
        more, rows = len(rows) > 100, rows[:100]
        ids = {r.admin_id for r in rows if r.admin_id}
        who = {a.id: a.email for a in db.scalars(select(AdminUser).where(AdminUser.id.in_(ids)))} if ids else {}
        staff = select(AdminUser) if admin.org_id is None else select(AdminUser).where(AdminUser.org_id == admin.org_id)
        people = db.scalars(staff.order_by(AdminUser.name, AdminUser.email).limit(500)).all()
        f = {"q": q, "by": by, "kind": kind if kind in auditlog.KINDS else "", "days": days, "custom": custom}
        return page(request, "audit.html", {"_s": s, "rows": rows, "who": who, "items": auditlog.describe(db, rows), "people": people,
                                            "kinds": {k: v[0] for k, v in auditlog.KINDS.items()}, "f": f, "pg": p, "more": more})

    return SimpleNamespace(session=session, page=page, need=need, go=go, login_redirect=login_redirect, gate=gate, audit=audit, deny=deny,
                           only_super=only_super, owner_only=owner_only, templates=templates)

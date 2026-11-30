"""Super Admin pages for on-prem customers: edition, Admin Server activation codes, the servers list, offline renewal."""

from __future__ import annotations

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import security
from ..config import settings
from ..models import Deployment, Org
from . import servers

EDITIONS = ("individual", "cloud", "onprem")


def register(app: FastAPI, h) -> None:
    def staff_session(request: Request, csrf: str):
        s = h.need(request, csrf)
        if s:
            h.only_super(s)
        return s

    @app.post("/orgs/{org_id}/edition")
    def org_edition(org_id: str, request: Request, csrf: str = Form(""), edition: str = Form(...), token_days: int = Form(90), cert_days: int = Form(30)):
        s = staff_session(request, csrf)
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            org = db.get(Org, org_id)
            if not org or edition not in EDITIONS:
                raise HTTPException(404, "No such organisation or edition.")
            if not 1 <= token_days <= settings.max_days or not 1 <= cert_days <= 90:
                raise HTTPException(422, f"License length 1-{settings.max_days} days; certificate 1-90 days.")
            org.edition, org.token_days, org.cert_days = edition, token_days, cert_days
            db.commit()
            h.audit(db, request, admin, "org_edition", "org", org.id, org_id=org.id, edition=edition, token_days=token_days, cert_days=cert_days)
            return h.go(f"/orgs/{org_id}", "Saved. Admin Servers get it at their next check-in.")
        except HTTPException as e:
            return h.go(f"/orgs/{org_id}", error=str(e.detail))
        finally:
            db.close()

    @app.post("/orgs/{org_id}/server-code", response_class=HTMLResponse)
    def org_server_code(org_id: str, request: Request, csrf: str = Form("")):
        s = staff_session(request, csrf)
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            org = db.get(Org, org_id)
            row, code = servers.create_server_code(db, admin, org)
            db.commit()
        except HTTPException as e:
            db.close()
            return h.go(f"/orgs/{org_id}", error=str(e.detail))
        h.audit(db, request, admin, "server_code_create", "server_code", row.id, org_id=org_id)
        return h.page(request, "server_code.html", {"_s": s, "org": org, "row": row, "code": code, "cloud_url": settings.public_url})

    @app.post("/deployments/{dep_id}/revoke")
    def deployment_revoke(dep_id: str, request: Request, csrf: str = Form(""), reason: str = Form("")):
        s = staff_session(request, csrf)
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            dep = db.get(Deployment, dep_id)
            if not dep:
                raise HTTPException(404, "No such Admin Server.")
            servers.revoke(db, dep)
            db.commit()
            h.audit(db, request, admin, "deployment_revoke", "deployment", dep.id, org_id=dep.org_id, reason=reason[:300])
            return h.go(f"/orgs/{dep.org_id}", "Admin Server switched off. It gets no new certificate; licenses it made run to their end.")
        except HTTPException as e:
            return h.go("/orgs", error=str(e.detail))
        finally:
            db.close()

    @app.post("/orgs/{org_id}/offline-renew", response_class=HTMLResponse)
    def org_offline_renew(org_id: str, request: Request, csrf: str = Form(""), request_text: str = Form("")):
        s = staff_session(request, csrf)
        if not s:
            return h.login_redirect()
        db, admin, _ = s
        try:
            answer, dep = servers.offline_answer(db, request_text, org_id, security.client_ip(request), app.state.keys)
            db.commit()
        except HTTPException as e:
            db.rollback()
            db.close()
            return h.go(f"/orgs/{org_id}", error=str(e.detail))
        h.audit(db, request, admin, "deployment_offline_renew", "deployment", dep.id, org_id=org_id)
        org = db.get(Org, org_id)
        return h.page(request, "offline_answer.html", {"_s": s, "org": org, "dep": dep, "answer": answer})

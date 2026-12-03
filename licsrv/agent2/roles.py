"""Who may do what on the Admin Panel pages of Agent API v2.

Owner: everything. Admin: people, devices, policies, downloads, updates. Supervisor: live agents, listen, reports and
recordings of their own teams. Auditor: read-only logs and reports. Recording rights (listen, download, delete) are
given per sign-in; the owner has all of them."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import security
from ..db import SessionLocal
from ..models import AdminUser, User
from .models import AdminScope, UserTeam

ROLES = ("owner", "admin", "supervisor", "auditor")
ROLE_NAMES = {"owner": "Owner", "admin": "Admin", "supervisor": "Supervisor", "auditor": "Auditor"}
RIGHTS = ("listen", "download", "delete")
LIMITED = ("supervisor", "auditor")

# Pages a Supervisor / Auditor may open (anything else answers 403). Sign-in, account and static files are always open.
_ALWAYS = ("/login", "/logout", "/password", "/security", "/settings", "/static/", "/healthz", "/v1/auth/", "/v1/me", "/v2/agent/")
_ALLOWED = {
    "supervisor": ("/live", "/listen", "/reports", "/recordings", "/calls", "/alerts"),
    "auditor": ("/logs", "/reports", "/recordings", "/calls", "/alerts"),
}


def scope_of(db: Session, admin: AdminUser) -> AdminScope:
    return db.get(AdminScope, admin.id) or AdminScope(admin_id=admin.id, team_ids=[], rights=[])


def rights(db: Session, admin: AdminUser) -> set[str]:
    if admin.org_id is not None and admin.role == "owner":
        return set(RIGHTS)
    return set(scope_of(db, admin).rights or [])


def team_filter(db: Session, admin: AdminUser) -> list[str] | None:
    """Teams a Supervisor is limited to (None = the whole organisation)."""
    if admin.role == "supervisor":
        return list(scope_of(db, admin).team_ids or [])
    return None


def users_in_scope(db: Session, admin: AdminUser) -> list[str]:
    q = select(User.id).where(User.org_id == admin.org_id)
    teams = team_filter(db, admin)
    if teams is not None:
        q = q.join(UserTeam, UserTeam.user_id == User.id).where(UserTeam.team_id.in_(teams or ["-"]))
    return list(db.scalars(q))


def can_manage(admin: AdminUser) -> bool:
    return admin.org_id is not None and admin.role in ("owner", "admin")


def install(app) -> None:
    """Keeps Supervisors and Auditors to their pages, so the existing license pages need no change."""

    @app.middleware("http")
    async def role_gate(request: Request, call_next):
        path = request.url.path
        if path != "/" and not path.startswith(_ALWAYS):
            data = security.read_session(request.cookies.get(security.COOKIE))
            if data:
                with SessionLocal() as db:
                    admin = db.get(AdminUser, data.get("a"))
                    role = admin.role if admin and admin.org_id is not None else None
                if role in LIMITED and not path.startswith(_ALLOWED[role]):
                    if path.startswith("/v1/"):
                        return JSONResponse({"detail": "Your role cannot do that."}, status_code=403)
                    return RedirectResponse(_ALLOWED[role][0], status_code=303)
        return await call_next(request)

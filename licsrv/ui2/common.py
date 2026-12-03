"""Shared bits for the ui2 pages."""

from __future__ import annotations

from fastapi import Request

from ..agent2 import roles


def org_session(h, request: Request, csrf: str | None = None, manage: bool = False):
    """(session, None) for an organisation's signed-in admin, else (None, response to return).
    session is (db, admin, csrf); the caller closes db (h.page closes it when given "_s")."""
    s = h.need(request, csrf)
    if not s:
        return None, h.login_redirect()
    if (r := h.gate(s)) is not None:
        return None, r
    if s[1].org_id is None:
        h.deny(s[0], "These pages are for an organisation's admins.")
    if manage and not roles.can_manage(s[1]):
        h.deny(s[0], "Only the owner or an admin can do that.")
    return s, None


def initials(name: str) -> str:
    parts = (name or "").split()
    if not parts:
        return "?"
    return (parts[0][:1] + (parts[-1][:1] if len(parts) > 1 else parts[0][1:2])).upper()

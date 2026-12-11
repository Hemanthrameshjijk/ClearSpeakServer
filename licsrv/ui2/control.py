"""ui2 pages: control (see licsrv/ui2/__init__.py). Alerts: what needs a look now, worked out from what the PCs report
(live status, events) and this server's own state (licences, subscription, Cloud link, disk). Nothing is stored."""

from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone

from fastapi import Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from .. import service
from ..agent2 import api, problems, roles
from ..agent2.models import AgentEvent, AgentLive, Team, UserTeam
from ..config import settings
from ..models import CloudLink, Device, License, Org, User
from .common import ends_in, initials, local_dt, org_session

OFFLINE_HOURS = 24  # a PC not heard from for longer than this is listed (once it has been seen at all)
OUTBOX_BACKLOG = 200  # events waiting on a PC: more than one upload batch means it has trouble sending
DOSE_PCT = 80  # hearing dose (share of the safe daily limit) worth a look
LICENCE_DAYS = 14  # offline licences and the subscription ending within this many days
CLOUD_STALE_HOURS = 24  # the Admin Server checks in with ClearSpeak Cloud every settings.server_checkin_hours (12 h by default)
CERT_DAYS = 7  # server certificate ending within this many days
DISK_PCT = 85  # data drive (recordings, logs) used

# What the page watches, shown in the "What we watch" card. Each is worked out on every visit; nothing to switch on.
RULES = [
    ("pc", "PC error", "Engine stopped, microphone or driver missing: the PC says it cannot work"),
    ("attention", "PC needs attention", "The PC is running but reports something to check"),
    ("update", "Update failed", "A PC could not install the version it was offered"),
    ("offline", f"PC offline over {OFFLINE_HOURS} h", "No heartbeat from a PC that has been used before"),
    ("outbox", "Upload backlog", f"More than {OUTBOX_BACKLOG} events waiting on a PC to reach this server"),
    ("dose", f"Hearing dose over {DOSE_PCT}%", "An agent near the safe daily listening limit (last 24 h)"),
    ("licence", f"Licence ends within {LICENCE_DAYS} days", "An offline licence or the subscription ending soon"),
    ("cloud", "Cloud link", f"No check-in for a day (it checks in every {settings.server_checkin_hours} h), an error, or the server certificate ending soon"),
    ("disk", f"Disk over {DISK_PCT}%", "The drive that holds recordings and logs"),
]
SERVER_KINDS = ("licence", "cloud", "disk")  # owner and admins only


def _aware(d):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def _ago(d: datetime, now: datetime) -> str:
    s = int((now - d).total_seconds())
    if s < 0:
        n = -s // 86400
        return f"in {n} day{'s' if n != 1 else ''}" if n else "today"
    if s < 3600:
        return f"{max(1, s // 60)} min ago"
    if s < 86400:
        return f"{s // 3600} h ago"
    n = s // 86400
    return f"{n} day{'s' if n != 1 else ''} ago"


def collect(db, admin, app) -> dict:
    """{"items", "today", "counts", "by_kind"} for this sign-in. Supervisors get their teams' PCs only; server-wide
    items (licences, subscription, Cloud link, disk, signing) go to the owner and admins."""
    now = datetime.now(timezone.utc)
    org = db.get(Org, admin.org_id)
    manage = roles.can_manage(admin)
    allowed = set(roles.users_in_scope(db, admin))
    names = {u.id: u.name for u in db.scalars(select(User).where(User.org_id == org.id))}
    member = {u: t for u, t in db.execute(select(UserTeam.user_id, UserTeam.team_id).join(User, User.id == UserTeam.user_id)
                                          .where(User.org_id == org.id))}
    teams = {t.id: t.name for t in db.scalars(select(Team).where(Team.org_id == org.id))}
    lives = {lv.device_id: lv for lv in db.scalars(select(AgentLive).where(AgentLive.org_id == org.id))}
    plan = ("Plan and licence", "/plan") if admin.role == "owner" else ("Server", "/server")

    def pc_link(uid: str, pc: str = "") -> tuple[str, str]:
        return ("PC logs", f"/logs?user={uid}") if admin.role == "auditor" else ("Open Live", f"/live?pc={pc}" if pc else "/live")

    items: list[dict] = []

    def add(kind, level, who, what, why, label, href, when=None, uid="", fix=""):
        items.append({"kind": kind, "level": level, "who": who, "what": what, "why": why, "fix": fix, "label": label, "href": href,
                      "ago": _ago(when, now) if when else "", "person": bool(uid), "uid": uid, "initials": initials(who),
                      "team": teams.get(member.get(uid, ""), "") if uid else ""})

    # ---- PCs: live status ----
    live_now: set[str] = set()  # PCs online that report a problem right now
    for d in db.scalars(select(Device).where(Device.org_id == org.id, Device.status == "active")):
        if d.user_id not in allowed:
            continue
        who = names.get(d.user_id, "?")
        lv = lives.get(d.id)
        st = (lv.state if lv else {}) or {}
        last = _aware(lv.last_at) if lv else _aware(d.last_seen_at)
        label, href = pc_link(d.user_id, d.id)
        if api.is_online(lv):
            if st.get("state") in ("error", "attention"):
                live_now.add(d.id)
                w = problems.status(str(st.get("problem") or "")[:600], st["state"])
                add("pc" if st["state"] == "error" else "attention", w["level"], who, w["title"], w["why"], label, href, last, d.user_id, w["fix"])
            try:
                waiting = int(st.get("outbox") or 0)
            except (TypeError, ValueError):
                waiting = 0
            if waiting > OUTBOX_BACKLOG:
                add("outbox", "warn", who, "Upload backlog", f"{waiting} events waiting on the PC to reach this server", label, href, last,
                    d.user_id)
        elif last and now - last > timedelta(hours=OFFLINE_HOURS):
            days = (now - last).days
            add("offline", "warn", who, "PC offline", f"Not heard from for {days} day{'s' if days != 1 else ''}" if days else
                f"Not heard from for {int((now - last).total_seconds() // 3600)} hours", label, href, last, d.user_id)
        upd = st.get("update") if isinstance(st.get("update"), dict) else {}
        if upd.get("state") == "failed":
            add("update", "bad", who, "Update failed", f"{upd.get('version') or 'New version'}: {str(upd.get('error') or 'no reason sent')[:160]}",
                "Updates" if manage else label, "/updates" if manage else href, last, d.user_id)

    # ---- PCs: events of the last 24 h (hearing dose; errors for the Today list) ----
    since = int((now - timedelta(hours=24)).timestamp() * 1000)
    today: list[dict] = []
    dose: dict[str, tuple[float, int]] = {}
    def recent(kind, *cols):
        q = select(*cols).where(AgentEvent.org_id == org.id, AgentEvent.ts >= since, AgentEvent.type == kind)
        if len(allowed) <= 900:
            q = q.where(AgentEvent.user_id.in_(allowed))
        return q.order_by(AgentEvent.ts.desc())

    cols = (AgentEvent.ts, AgentEvent.user_id, AgentEvent.type, AgentEvent.body)
    for e in db.execute(recent("exposure", *cols)):
        if e.user_id not in allowed:
            continue
        b = e.body if isinstance(e.body, dict) else {}
        try:
            pct = float(b.get("dose_pct") or 0)
        except (TypeError, ValueError):
            continue
        if pct > dose.get(e.user_id, (0.0, 0))[0]:
            dose[e.user_id] = (pct, e.ts)
    # Errors and PC problems of the last 24 h, each with whether it is fixed (problems.history pairs start and clear).
    q = select(AgentEvent.ts, AgentEvent.device_id, AgentEvent.user_id, AgentEvent.type, AgentEvent.body).where(
        AgentEvent.org_id == org.id, AgentEvent.ts >= since, AgentEvent.type.in_(problems.HISTORY_TYPES))
    if len(allowed) <= 900:
        q = q.where(AgentEvent.user_id.in_(allowed))
    hist = [tuple(e) for e in db.execute(q.order_by(AgentEvent.ts.desc()).limit(1000)) if e.user_id in allowed]
    for x in problems.history(hist[::-1], live_now)[:20]:
        when = datetime.fromtimestamp(x["ts"] / 1000, timezone.utc)
        fixed = ""
        if x["lasting"]:
            fixed = "Still now" if x["now"] else (f"Fixed {_ago(datetime.fromtimestamp(x['until'] / 1000, timezone.utc), now)}, after "
                                                  f"{problems.took(x['until'] - x['ts'])}" if x["until"] else "Not reported now (PC offline)")
        today.append({"who": names.get(x["uid"], "?"), "what": x["title"], "why": x["why"], "fix": x["fix"], "level": x["level"],
                      "uid": x["uid"], "ago": _ago(when, now), "fixed": fixed, "now": x["now"]})
    for uid, (pct, ts) in dose.items():
        if pct >= DOSE_PCT:
            add("dose", "warn", names.get(uid, "?"), "Hearing dose", f"{pct:.0f}% of the safe daily limit", "Report", f"/reports/person/{uid}",
                datetime.fromtimestamp(ts / 1000, timezone.utc), uid)

    # ---- licences, subscription, Cloud link, disk (owner and admins) ----
    if manage:
        soon = now + timedelta(days=LICENCE_DAYS)
        for lic in db.scalars(select(License).where(License.org_id == org.id, License.status == "active", License.online.is_(False))):
            exp = _aware(lic.expires_at)
            if lic.user_id in allowed and exp and now <= exp <= soon:
                add("licence", "warn", names.get(lic.user_id, "?"), "Licence ends soon",
                    f"Offline licence ends {ends_in(exp, now)} ({local_dt(exp).strftime('%d %b')})", "Licences", "/licenses", None, lic.user_id)
        st = service.org_state(db, org)
        # One cause, one alert: when this server cannot make licences, its message says why (plan ended, or no Cloud
        # check-in) and when agents stop; the "subscription ended", "expired" and "certificate ended" alerts said the same.
        problem = getattr(app.state.keys, "problem", None)
        why = problem() if callable(problem) else ""
        if not st["valid"]:
            if not why:
                add("licence", "bad", "Subscription", "Has ended", "New licences cannot be made until it is renewed", *plan)
        elif st["days_left"] <= LICENCE_DAYS:
            add("licence", "warn", "Subscription", "Ends soon", f"Ends {ends_in(st['paid_until'])}", *plan)
        if why:
            add("cloud", "bad", "This server", "Cannot make licences", str(why)[:300], *plan)
        link = db.get(CloudLink, 1) if app.state.mode == "onprem" else None
        if link is not None:
            seen = _aware(link.last_checkin_at)
            if link.status in ("suspended", "expired", "revoked") and not (why and link.status == "expired"):
                add("cloud", "bad", "Cloud link", link.status.capitalize(), link.message or link.last_error or "Ask ClearSpeak support", *plan)
            elif link.last_error:
                add("cloud", "bad", "Cloud link", "Check-in failed", link.last_error[:200], *plan, seen)
            elif link.status == "active" and seen and now - seen > timedelta(hours=CLOUD_STALE_HOURS):
                add("cloud", "warn", "Cloud link", "No check-in for a day", f"Last check-in {_ago(seen, now)}", *plan, seen)
            cexp = _aware(link.cert_exp)
            if link.status == "active" and cexp and cexp - now < timedelta(days=CERT_DAYS) and not why:
                add("cloud", "bad" if cexp <= now else "warn", "Cloud link", "Server certificate ends soon" if cexp > now else "Server certificate ended",
                    f"{'Ends' if cexp > now else 'Ended'} {local_dt(cexp).strftime('%d %b %Y, %H:%M')}; it renews at each Cloud check-in", *plan)
        try:
            du = shutil.disk_usage(api.data_dir())
            used = du.used * 100 / du.total if du.total else 0
        except OSError:
            du, used = None, 0
        if du and used >= DISK_PCT:
            add("disk", "warn", "Disk", "Almost full", f"{used:.0f}% used on the drive that holds recordings and logs ({du.free // 2**30} GB free)",
                "Server", "/server")

    items.sort(key=lambda x: (x["level"] != "bad", x["who"].lower()))
    counts = {"all": len(items), "bad": sum(1 for x in items if x["level"] == "bad"), "warn": sum(1 for x in items if x["level"] == "warn")}
    by_kind = {k: sum(1 for x in items if x["kind"] == k) for k, *_ in RULES}
    return {"items": items, "today": today, "counts": counts, "by_kind": by_kind}


def register(app, h) -> None:
    @app.get("/alerts", response_class=HTMLResponse)
    def alerts_page(request: Request, tab: str = "all"):
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        data = collect(db, admin, app)
        if tab not in ("all", "bad", "warn"):
            tab = "all"
        manage = roles.can_manage(admin)
        shown = [x for x in data["items"] if tab == "all" or x["level"] == tab]
        rules = [{"name": n, "desc": d, "n": data["by_kind"].get(k, 0)} for k, n, d in RULES if manage or k not in SERVER_KINDS]
        return h.page(request, "ui2_alerts.html", {"_s": s, "tab": tab, "shown": shown, "counts": data["counts"], "today": data["today"],
                                                   "rules": rules, "manage": manage})

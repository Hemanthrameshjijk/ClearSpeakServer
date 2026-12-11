"""ui2 pages: Overview, the Admin Server's home page ("/") for an organisation's sign-ins (see licsrv/ui2/__init__.py).

Every figure comes from data the server already has: PCs' last heartbeats (AgentLive), call.summary and exposure events,
licences, stored files, the Cloud link row and the retention settings. A figure that is not known is shown as "-" or left
out, never guessed. `/?part=1` answers only the numbers, so the page refreshes them every 5 seconds without a reload."""

from __future__ import annotations

import shutil
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Request
from sqlalchemy import func, select

from ..agent2 import api, problems, roles
from ..agent2.models import AgentEvent, AgentFile, AgentLive, Team, UserTeam
from ..config import settings
from ..models import CloudLink, Device, License, User
from .common import initials, local_dt

ATTENTION_DOSE = 80  # hearing dose (% of the daily limit) from which a person is listed under Needs attention
SOON_DAYS = 14  # licences ending within this many days are listed
SHORT_CALL_S = 15  # calls shorter than this are left out (as agent2.web.SHORT_CALL_S)
DISK_WARN_PCT = 85  # the disk bar turns orange (as the Alerts page's "Disk almost full"), and red from DISK_FULL_PCT
DISK_FULL_PCT = 95


def _aware(d):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def classify(lv: AgentLive | None) -> str:
    """call | online | error | check | offline, by the same rules as the Live agents page."""
    if not api.is_online(lv):
        return "offline"
    st = (lv.state if lv else {}) or {}
    if st.get("state") == "error":
        return "error"
    if st.get("in_call"):
        return "call"
    if st.get("state") == "attention":
        return "check"
    return "online"


def talk(seconds: float) -> str:
    """Talk time as '212 h' / '3 h 20 min' / '45 min'."""
    m = int(round((seconds or 0) / 60))
    if m >= 600:
        return f"{m // 60:,} h"
    if m >= 60:
        return f"{m // 60} h {m % 60} min" if m % 60 else f"{m // 60} h"
    return f"{m} min"


def mmss(seconds: float) -> str:
    s = int(round(seconds or 0))
    return f"{s // 60}:{s % 60:02d}"


def size(n: int) -> str:
    if n >= 10 * 1024**3:
        return f"{n / 1024**3:,.0f} GB"
    if n >= 1024**3:
        return f"{n / 1024**3:.1f} GB"
    if n >= 1024**2:
        return f"{n / 1024**2:,.0f} MB"
    return f"{n / 1024:,.0f} KB" if n else "0 GB"


# The call figures read many events; the page asks every 5 seconds, so they are kept for a short while per
# organisation and scope (the PCs' live state is not cached).
_CACHE: dict = {}
_CACHE_S = 30


def _calls(db, org_id, allowed, member, tz, since_ms, today_ms):
    """Calls per hour today and over the 7 days before, calls and talk time today, today's highest hearing dose per
    person, and per team: calls, talk seconds and accent-on seconds."""
    key = (org_id, today_ms, frozenset(allowed))
    hit = _CACHE.get(key)
    mono = time.monotonic()
    if hit and mono - hit[0] < _CACHE_S:
        return hit[1]
    team_calls = defaultdict(lambda: {"calls": 0, "secs": 0.0, "accent": 0.0, "pct": False})
    today_h, past_h = [0] * 24, [0] * 24
    calls_today, secs_today = 0, 0.0
    dose: dict[str, float] = {}
    q = select(AgentEvent.ts, AgentEvent.user_id, AgentEvent.type, AgentEvent.body).where(AgentEvent.org_id == org_id, AgentEvent.ts >= since_ms, AgentEvent.type.in_(["call.summary", "exposure"]))
    for e in db.execute(q):
        if e.user_id not in allowed:
            continue
        b = e.body or {}
        if e.type == "exposure":
            if e.ts >= today_ms:
                try:
                    dose[e.user_id] = max(dose.get(e.user_id, 0.0), float(b.get("dose_pct") or 0))
                except (TypeError, ValueError):
                    pass
            continue
        try:
            secs = max(0.0, float(b.get("duration_s") or 0))
        except (TypeError, ValueError):
            secs = 0.0
        if secs < SHORT_CALL_S:  # a misdial: not a call in the counts and averages (as on Reports)
            continue
        hour = datetime.fromtimestamp(e.ts / 1000, timezone.utc).astimezone(tz).hour
        if e.ts < today_ms:
            past_h[hour] += 1
            continue
        today_h[hour] += 1
        calls_today += 1
        secs_today += secs
        t = team_calls[member.get(e.user_id, "")]
        t["calls"] += 1
        t["secs"] += secs
        pct = b.get("features_pct")
        if isinstance(pct, dict) and "accent" in pct:
            try:
                t["accent"] += secs * max(0.0, min(100.0, float(pct.get("accent") or 0))) / 100
                t["pct"] = True
            except (TypeError, ValueError):
                pass

    out = (today_h, past_h, calls_today, secs_today, dose, dict(team_calls))
    if len(_CACHE) > 200:
        _CACHE.clear()
    _CACHE[key] = (mono, out)
    return out


def build(db, admin, now: datetime | None = None) -> dict:
    """Everything the Overview shows, for this sign-in's scope (a Supervisor: their teams only)."""
    now_local = local_dt(now or datetime.now(timezone.utc))  # the Admin Server's own time zone = the site's
    now_utc = now_local.astimezone(timezone.utc)
    tz = now_local.tzinfo
    org_id = admin.org_id
    limited = admin.role in roles.LIMITED
    boss = roles.can_manage(admin)
    allowed = set(roles.users_in_scope(db, admin))
    names = {u.id: u.name for u in db.scalars(select(User).where(User.org_id == org_id))}
    member = {u: t for u, t in db.execute(select(UserTeam.user_id, UserTeam.team_id).join(User, User.id == UserTeam.user_id)
                                          .where(User.org_id == org_id))}
    team_filter = roles.team_filter(db, admin)
    teams = [t for t in db.scalars(select(Team).where(Team.org_id == org_id).order_by(Team.name))
             if team_filter is None or t.id in team_filter]

    # ---- live status of every PC in scope
    lives = {lv.device_id: lv for lv in db.scalars(select(AgentLive).where(AgentLive.org_id == org_id))}
    counts = {"call": 0, "online": 0, "error": 0, "check": 0, "offline": 0}
    blank = lambda: {"online": 0, "call": 0, "calls": 0, "secs": 0.0, "accent": 0.0, "pct": False}  # noqa: E731
    per_team = defaultdict(blank)
    attention, failed_updates = [], defaultdict(list)
    for d in db.scalars(select(Device).where(Device.org_id == org_id, Device.status == "active")):
        if d.user_id not in allowed:
            continue
        lv = lives.get(d.id)
        k = classify(lv)
        counts[k] += 1
        st = (lv.state if lv else {}) or {}
        team = member.get(d.user_id, "")
        per_team[team]  # every team with a PC gets a row, "" = people in no team
        if k != "offline":
            per_team[team]["online"] += 1
            if k == "call":
                per_team[team]["call"] += 1
        if k in ("error", "check"):
            why = problems.status(str(st.get("problem") or "")[:600], "error" if k == "error" else "attention")
            attention.append({"kind": k, "who": names.get(d.user_id, "?"), "text": f"{why['title']}: {why['why']}", "fix": why["fix"],
                              "pc": d.id, "uid": d.user_id,
                              "action": "Live" if k == "error" else "Message"})
        upd = st.get("update") if isinstance(st.get("update"), dict) else {}
        if upd.get("state") == "failed":
            failed_updates[str(upd.get("version") or "")].append(d.id)
    online = counts["call"] + counts["online"] + counts["error"] + counts["check"]

    # ---- calls: today by hour, and the same hours' average over the 7 days before today
    midnight = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
    since_ms = int((midnight - timedelta(days=7)).timestamp() * 1000)
    today_ms = int(midnight.timestamp() * 1000)
    today_h, past_h, calls_today, secs_today, dose, team_calls = _calls(db, org_id, allowed, member, tz, since_ms, today_ms)
    for team, v in team_calls.items():
        t = per_team[team]
        t["calls"] += v["calls"]
        t["secs"] += v["secs"]
        t["accent"] += v["accent"]
        t["pct"] = t["pct"] or v["pct"]

    hour_now = now_local.hour
    avg = [n / 7 for n in past_h]
    used = [h for h in range(24) if today_h[h] or (h > hour_now and avg[h] > 0)]
    bars = []
    if used:
        lo, hi = min(min(used), hour_now), max(max(used), hour_now)
        lo = min(lo, max(0, hi - 7))  # at least 8 hours wide, so one busy hour does not fill the card
        top = max([today_h[h] for h in range(lo, hi + 1)] + [avg[h] for h in range(hour_now + 1, hi + 1)] + [1])
        for h in range(lo, hi + 1):
            later = h > hour_now
            v = avg[h] if later else today_h[h]
            bars.append({"h": h, "later": later, "v": v, "pct": round(100 * v / top) if v else 0,
                         "title": (f"{h:02d}:00 - usually {v:.1f} calls (average of the last 7 days)" if later
                                   else f"{h:02d}:00 - {today_h[h]} call{'s' if today_h[h] != 1 else ''} today")})
    has_later = any(b["later"] and b["v"] for b in bars)

    # ---- teams now
    team_rows = []
    show_accent = any(v["pct"] for v in per_team.values())
    for t in teams + ([None] if "" in per_team and team_filter is None else []):
        v = per_team[t.id] if t and t.id in per_team else (per_team[""] if t is None else blank())
        team_rows.append({"name": t.name if t else "No team", "online": v["online"], "call": v["call"],
                          "avg": mmss(v["secs"] / v["calls"]) if v["calls"] else "-",
                          "accent": round(100 * v["accent"] / v["secs"]) if v["pct"] and v["secs"] else None})

    # ---- needs attention: PCs (errors, then checks), hearing dose, failed updates, licences ending soon
    attention.sort(key=lambda x: (x["kind"] != "error", x["who"].lower()))
    for uid, pct in sorted(dose.items(), key=lambda x: -x[1]):
        if pct >= ATTENTION_DOSE:
            attention.append({"kind": "check", "who": names.get(uid, "?"), "text": f"Hearing dose {round(pct)}% of the daily limit", "uid": uid,
                              "action": "Report", "href": f"/reports/person/{uid}"})
    for ver, pcs in sorted(failed_updates.items()):
        attention.append({"kind": "check", "who": f"{len(pcs)} PC{'s' if len(pcs) != 1 else ''}",
                          "text": f"Update {ver} failed to install" if ver else "An update failed to install",
                          "action": "Updates" if boss else "Live",
                          "href": "/updates" if boss else (f"/live?pc={pcs[0]}" if len(pcs) == 1 else "/live")})
    soon = 0
    if not limited:
        soon = db.scalar(select(func.count()).select_from(License).where(License.org_id == org_id, License.status == "active",
                                                                         License.expires_at > now_utc,
                                                                         License.expires_at <= now_utc + timedelta(days=SOON_DAYS))) or 0
        if soon:
            attention.append({"kind": "check", "who": f"{soon} licence{'s' if soon != 1 else ''}", "text": f"End in the next {SOON_DAYS} days",
                              "action": "Renew", "href": "/licenses"})
    for a in attention:
        if "href" not in a:  # a PC: open it on Live agents (Auditors cannot: their report instead)
            if admin.role == "auditor":
                a["action"], a["href"] = "Report", f"/reports/person/{a['uid']}"
            else:
                a["href"] = f"/live?pc={a['pc']}"
        if admin.role == "auditor" and a["href"].startswith("/live"):
            a["href"] = ""  # failed updates: no page an Auditor may open

    # ---- this server (owner and admins only)
    server = None
    if not limited:
        files = {k: int(v or 0) for k, v in db.execute(select(AgentFile.kind, func.coalesce(func.sum(AgentFile.size), 0))
                                                         .where(AgentFile.org_id == org_id).group_by(AgentFile.kind)).all()}
        stored = sum(files.values())
        disk = None
        try:
            p = Path(settings.data_dir)
            if p.exists():
                u = shutil.disk_usage(p)
                disk = {"total": u.total, "free": u.free, "used": u.used}
        except OSError:
            disk = None
        link = db.get(CloudLink, 1)
        cert = _aware(link.cert_exp) if link else None
        checkin = _aware(link.last_checkin_at) if link else None
        server = {"stored": size(stored), "recordings": size(files.get("recording", 0)), "logs": size(files.get("log", 0)),
                  # The bar is how full the disk is (everything on it, not only ClearSpeak's files), coloured by fullness.
                  "disk": ({"total": size(disk["total"]), "free": size(disk["free"]), "pct": round(100 * disk["used"] / disk["total"]),
                            "ours": max(1 if stored else 0, round(100 * stored / disk["total"])),
                            "level": "bad" if 100 * disk["used"] / disk["total"] >= DISK_FULL_PCT else
                                     ("warn" if 100 * disk["used"] / disk["total"] >= DISK_WARN_PCT else "ok")}
                           if disk and disk["total"] else None),
                  "checkin_hours": settings.server_checkin_hours,
                  "keep_rec": settings.keep_recordings_days, "keep_tr": settings.keep_transcripts_days,
                  "cert": cert.astimezone(tz) if cert else None, "cert_days": (cert - now_utc).days if cert else None,
                  "cert_ok": bool(cert and cert > now_utc),
                  "checkin": checkin.astimezone(tz) if checkin else None,
                  "checkin_today": bool(checkin and checkin.astimezone(tz).date() == now_local.date()),
                  "link_error": (link.last_error if link else "") or "", "linked": link is not None}

    first = (admin.name or admin.email.split("@")[0]).split()
    return {
        "greeting": "Good morning" if hour_now < 12 else ("Good afternoon" if hour_now < 17 else "Good evening"),
        "first_name": first[0] if first else "",
        "today": f"{now_local:%A} {now_local.day} {now_local:%B}",
        "now_hm": f"{now_local:%H:%M}",
        "counts": counts, "online": online, "attn": counts["error"] + counts["check"],
        "calls_today": calls_today, "talk_today": talk(secs_today),
        "bars": bars, "has_later": has_later,
        "teams": team_rows, "show_accent": show_accent,
        "attention": attention, "soon": soon,
        "server": server, "limited": limited, "boss": boss,
    }


def register(app, h) -> None:
    def overview(request: Request, s, msg: str = ""):
        """Called by the "/" handler in licsrv/web.py for an organisation's sign-in on an Admin Server."""
        db, admin, _ = s
        part = request.query_params.get("part") == "1"
        return h.page(request, "ui2_overview.html", {"_s": s, "ov": build(db, admin), "part": part, "msg": msg, "initials": initials})

    app.state.ui2_overview = overview

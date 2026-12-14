"""ui2 pages: Technical (see licsrv/ui2/__init__.py). One row per agent; opening one shows everything that happened on that
person's PC (calls, errors and problems, checks and hearing, app and PC, admin actions) in tabs. The person's report page
keeps only the calls. Nothing is stored here: it is read from the same events the report uses."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from fastapi import Query, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from ..agent2 import api, history, policy as pol, problems, roles
from ..agent2.models import AgentEvent, AgentLive
from ..models import Device, Org, User
from .agents import person_rows
from . import common
from .common import org_session

MAX_DAYS = 366
SHORT_CALL_S = 15  # as Reports (agent2.web.SHORT_CALL_S): a shorter call is a misdial


def _hm(seconds: float) -> str:
    m = int(round((seconds or 0) / 60))
    return f"{m // 60}:{m % 60:02d}"


def errors_for(db, org_id: str, user_ids: set, since: int, until: int | None) -> list[dict]:
    """Errors and warnings of these people's PCs in the period, newest first, with when each was fixed and which PC it was."""
    if not user_ids:
        return []
    live_now = set()
    pcs = {d.id: d for d in db.scalars(select(Device).where(Device.org_id == org_id, Device.user_id.in_(user_ids)))}
    for d in pcs.values():
        if d.status != "active":
            continue
        lv = db.get(AgentLive, d.id)
        if lv and api.is_online(lv) and ((lv.state or {}).get("state") in ("error", "attention")):
            live_now.add(d.id)
    q = select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.user_id.in_(user_ids), AgentEvent.ts >= since,
                                 AgentEvent.type.in_(list(problems.HISTORY_TYPES))).order_by(AgentEvent.ts)
    if until is not None:
        q = q.where(AgentEvent.ts < until)
    rows = [(e.ts, e.device_id, e.user_id, e.type, e.body or {}) for e in db.scalars(q)]
    out = problems.history(rows, live_now)
    for x in out:
        d = pcs.get(x["device_id"])
        x["pc"] = (d.device_code[:9] if d and d.device_code else "")
        x["day"] = common.local_ms(x["ts"]).strftime("%Y-%m-%d")
        x["day_label"] = common.local_ms(x["ts"]).strftime("%A %d %B %Y")
        x["took"] = problems.took(x["until"] - x["ts"]) if x["until"] else ""
    return out


def error_rows(db, org_id: str, user_id: str, since: int, until: int | None) -> list[dict]:
    """Errors and warnings of one person's PCs in the period, newest first."""
    return errors_for(db, org_id, {user_id}, since, until)


def overview(db, org_id: str, user_ids: set, days: int = 7) -> dict:
    """Numbers for the cards on the Technical list: problems of the given people over the last `days` days."""
    since = int(common.midnight(common.local_now().date() - timedelta(days=days - 1)).timestamp() * 1000)
    out = errors_for(db, org_id, user_ids, since, None)
    return {"errors": sum(1 for x in out if x["level"] == "bad"), "warnings": sum(1 for x in out if x["level"] == "warn"),
            "open": sum(1 for x in out if x["now"]), "agents": len({x["uid"] for x in out}), "days": days}


def feature_summary(db, org_id: str, user_id: str, since: int, until: int | None) -> dict:
    """Share of talk time each feature (and caller-side feature) was on, accent voices, call apps, pre-shift checks and the
    highest hearing dose: the same figures as the person's report (calls under SHORT_CALL_S seconds left out, None where
    the PC sent nothing, "Off" for a feature the rules or the plan switch off)."""
    q = select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.user_id == user_id, AgentEvent.ts >= since,
                                 AgentEvent.type.in_(["call.summary", "preshift", "exposure"]))
    if until is not None:
        q = q.where(AgentEvent.ts < until)
    secs_all, on = 0.0, {"nc": 0.0, "bvc": 0.0, "accent": 0.0}
    spk = {k: 0.0 for _, k, _ in problems.SPEAKER_FEATURES}
    spk_secs, pre_ok, pre_all, dose = 0.0, 0, 0, None
    voices, apps = defaultdict(float), defaultdict(int)

    def pct(v):
        try:
            return max(0.0, min(100.0, float(v or 0)))
        except (TypeError, ValueError):
            return 0.0

    for e in db.scalars(q):
        b = e.body or {}
        if e.type == "preshift":
            pre_all += 1
            pre_ok += 1 if str(b.get("verdict", "")).lower() in ("good", "ok", "pass", "ready") else 0
            continue
        if e.type == "exposure":
            try:
                dose = max(dose or 0.0, float(b.get("dose_pct") or 0))
            except (TypeError, ValueError):
                pass
            continue
        try:
            secs = float(b.get("duration_s") or 0)
        except (TypeError, ValueError):
            secs = 0.0
        if secs < SHORT_CALL_S:
            continue
        fp = b.get("features_pct") or {}
        secs_all += secs
        for k in on:
            on[k] += secs * pct(fp.get(k)) / 100
        voice = str(b.get("accent_voice") or "")
        if voice and pct(fp.get("accent")) > 0:
            voices[voice] += secs * pct(fp.get("accent")) / 100
        for a in [str(x) for x in (b.get("apps") or []) if x][:3]:
            apps[a] += 1
        side = {k: pct(fp[k]) for _, k, _ in problems.SPEAKER_FEATURES if fp.get(k) is not None}
        if side:
            spk_secs += secs
            for k, v in side.items():
                spk[k] += secs * v / 100
    share = lambda v: round(100 * v / secs_all) if secs_all else None  # noqa: E731  (None: no talk time, no figure)
    org = db.get(Org, org_id)
    rules = pol.effective(db, org, user_id)[0].get("features", {}) if org else {}
    return {"summary": {"nc": share(on["nc"]), "bvc": share(on["bvc"]), "accent": share(on["accent"]),
                        "preshift": f"{pre_ok} of {pre_all}" if pre_all else "no check run",
                        "dose": round(dose) if dose is not None else None,
                        "speaker": [(label, round(100 * spk[k] / spk_secs)) for _, k, label in problems.SPEAKER_FEATURES if spk[k] > 0] if spk_secs else None,
                        "speaker_off": [label for _, k, label in problems.SPEAKER_FEATURES if spk_secs and spk[k] <= 0],
                        "off": {f: ("Not in the plan" if f not in (org.features or []) else "Off by the rules")
                                for f in ("nc", "bvc", "accent") if (rules.get(f) or {}).get("mode") == "off"}},
            "voices": sorted(((v, _hm(sec)) for v, sec in voices.items()), key=lambda x: x[0]),
            "apps": sorted(apps.items(), key=lambda x: -x[1])[:5]}


def _range(from_date: str, to_date: str, days: int):
    """The period of the date picker: (days, custom, since_ms, until_ms, query string). Whole days in the site's time zone,
    both ends included (common.period)."""
    d0, d1, days, custom, _ = common.period(min(days, MAX_DAYS), from_date, to_date)
    since = int(common.midnight(d0).timestamp() * 1000)
    until_ms = int(common.midnight(d1 + timedelta(days=1)).timestamp() * 1000) if custom else None
    return days, custom, since, until_ms, (f"from={from_date}&to={to_date}" if custom else f"days={days}")


def register(app, h) -> None:
    @app.get("/technical", response_class=HTMLResponse)
    def technical_page(request: Request, q: str = ""):
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "supervisor":
            h.deny(db, "Technical is for owners, admins and auditors.")
        allowed = set(roles.users_in_scope(db, admin))
        rows = [x for x in person_rows(db, db.get(Org, admin.org_id)) if x["id"] in allowed]
        needle = q.strip().lower()
        if needle:
            rows = [x for x in rows if needle in f"{x['name']} {x['email']} {x['employee_id']}".lower()]
        since = int(common.midnight(common.local_now().date() - timedelta(days=6)).timestamp() * 1000)
        per: dict[str, dict] = {}
        for x in errors_for(db, admin.org_id, {r["id"] for r in rows}, since, None):
            c = per.setdefault(x["uid"], {"bad": 0, "warn": 0, "open": 0})
            c["bad" if x["level"] == "bad" else "warn"] += 1
            c["open"] += 1 if x["now"] else 0
        for r in rows:
            r["errs"] = per.get(r["id"], {"bad": 0, "warn": 0, "open": 0})
        return h.page(request, "ui2_technical.html", {"_s": s, "rows": rows, "q": q, "ov": overview(db, admin.org_id, allowed)})

    @app.get("/technical/errors", response_class=HTMLResponse)
    def technical_all_errors(request: Request, days: int = 7, level: str = "", from_date: str = Query("", alias="from"),
                             to_date: str = Query("", alias="to")):
        """Every error and warning of every agent you can see, in the period (the cards of the Technical page open this)."""
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "supervisor":
            h.deny(db, "Technical is for owners, admins and auditors.")
        allowed = set(roles.users_in_scope(db, admin))
        days, custom, since, until_ms, qr = _range(from_date, to_date, days)
        errs = errors_for(db, admin.org_id, allowed, since, until_ms)
        names = {u.id: u.name for u in db.scalars(select(User).where(User.id.in_(allowed)))} if allowed else {}
        for x in errs:
            x["agent"] = names.get(x["uid"], "?")
        n_bad, n_warn = sum(1 for x in errs if x["level"] == "bad"), sum(1 for x in errs if x["level"] == "warn")
        level = level if level in ("bad", "warn", "open") else ""
        shown = [x for x in errs if not level or (x["now"] if level == "open" else x["level"] == level)]
        return h.page(request, "ui2_technical_errors.html", {
            "_s": s, "user": None, "errs": shown[:500], "n_all": len(errs), "n_bad": n_bad, "n_warn": n_warn,
            "n_open": sum(1 for x in errs if x["now"]), "n_fixed": 0, "level": level, "days": days, "custom": custom, "qr": qr,
            "can_logs": True, "zone": common.tz_label()})

    @app.get("/technical/{user_id}", response_class=HTMLResponse)
    def technical_agent(user_id: str, request: Request, days: int = 7, hk: str = "", hn: int = 300,
                        from_date: str = Query("", alias="from"), to_date: str = Query("", alias="to")):
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "supervisor":
            h.deny(db, "Technical is for owners, admins and auditors.")
        user = db.get(User, user_id)
        if not user or user.org_id != admin.org_id or user_id not in set(roles.users_in_scope(db, admin)):
            h.deny(db, "That person is not one of yours.")
        days, custom, since, until_ms, qr = _range(from_date, to_date, days)
        owner_view = admin.role == "owner"  # admin actions come from the audit log, which only the owner reads
        allx = history.build(db, admin, user_id, since, owner_view)
        allx = [x for x in allx if x["kind"] != "calls"]  # calls are on the person's report, not here
        if until_ms is not None:
            allx = [x for x in allx if x["ts"] < until_ms]
        counts = {k: sum(1 for x in allx if x["kind"] == k) for k in history.KINDS if k != "calls" and (k != "admin" or owner_view)}
        hk = hk if hk in counts else ""
        shown = [x for x in allx if not hk or x["kind"] == hk]
        hn = max(50, min(hn, history.MAX_ROWS))
        feats = feature_summary(db, admin.org_id, user_id, since, until_ms)
        errs = error_rows(db, admin.org_id, user_id, since, until_ms)
        return h.page(request, "ui2_technical_agent.html", {
            **feats, "errors": errs[:500], "errors_total": len(errs), "open_now": sum(1 for x in errs if x["now"]),
            "can_logs": admin.role != "supervisor", "_s": s, "user": user, "hist": shown[:hn], "hist_total": len(shown), "hist_all": len(allx), "hist_counts": counts,
            "hist_kinds": history.KINDS, "hk": hk, "hn": hn, "days": days, "custom": custom, "qr": qr, "zone": common.tz_label()})

    @app.get("/technical/{user_id}/errors", response_class=HTMLResponse)
    def technical_errors(user_id: str, request: Request, days: int = 7, level: str = "",
                         from_date: str = Query("", alias="from"), to_date: str = Query("", alias="to")):
        """Every error and warning of this person's PCs in the period, with where it came from, why, how to fix it and when it was fixed."""
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        if admin.role == "supervisor":
            h.deny(db, "Technical is for owners, admins and auditors.")
        user = db.get(User, user_id)
        if not user or user.org_id != admin.org_id or user_id not in set(roles.users_in_scope(db, admin)):
            h.deny(db, "That person is not one of yours.")
        days, custom, since, until_ms, qr = _range(from_date, to_date, days)
        errs = error_rows(db, admin.org_id, user_id, since, until_ms)
        n_bad, n_warn = sum(1 for x in errs if x["level"] == "bad"), sum(1 for x in errs if x["level"] == "warn")
        level = level if level in ("bad", "warn", "open") else ""
        shown = [x for x in errs if not level or (x["now"] if level == "open" else x["level"] == level)]
        return h.page(request, "ui2_technical_errors.html", {
            "_s": s, "user": user, "errs": shown[:500], "n_all": len(errs), "n_bad": n_bad, "n_warn": n_warn,
            "n_open": sum(1 for x in errs if x["now"]), "n_fixed": sum(1 for x in errs if x["lasting"] and x["until"]),
            "level": level, "days": days, "custom": custom, "qr": qr, "can_logs": admin.role != "supervisor", "zone": common.tz_label()})

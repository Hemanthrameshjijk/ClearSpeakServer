"""ui2 pages: Calls (the list) and one call (see licsrv/ui2/__init__.py).

A call is what the PCs sent about it, joined on (PC, call id): the `call.summary` / `call.quality` events, the recording
(AgentFile) and the masked transcript. Any of the three may be missing: recording and transcript upload follow the
policy, and a summary only arrives when the PC sends it. Playing, holding and deleting the recording stay on the
/recordings/{id}/... routes (their rights checks and audit log)."""

from __future__ import annotations

import csv
import io
import struct
import time
from types import SimpleNamespace
from urllib.parse import quote
from datetime import datetime, timedelta, timezone

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import and_, or_, select

from ..agent2 import api, askmodel, asr, policy as pol, roles, wavmix
from ..agent2.models import AgentEvent, AgentFile, Team, Transcript, UserTeam
from ..config import call_form_enabled, settings
from ..models import Device, Org, User
from .common import initials, local_ms, local_now, midnight, org_session, parse_day, tz_label

DAY_MS = 86_400_000
PERIODS = ((1, "Last 24 hours"), (7, "Last 7 days"), (30, "Last 30 days"), (90, "Last 90 days"))
HAS = (("", "All calls"), ("any", "Audio or transcript"), ("audio", "Has audio"), ("transcript", "Has transcript"),
       ("none", "Summary only"))
LENGTHS = ((0, "Any length"), (60, "Over 1 min"), (300, "Over 5 min"), (600, "Over 10 min"))
MAX_ROWS = 500
# The most calls one list reads (newest first). With ~1000 PCs a week holds far more; past this the page says so.
SCAN_CAP = 5000
MAX_DAYS = 92
BARS = 96
SHORT_CALL_S = 15  # as Reports (agent2.web.SHORT_CALL_S): a shorter call is a misdial, hidden unless asked for


def _pct(v) -> float:
    try:
        return max(0.0, min(100.0, float(v or 0)))
    except (TypeError, ValueError):
        return 0.0


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _aware(d):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def call_key(device_id: str, call_id: str, event_id: str = "", rec_id: str = "") -> str:
    """The id in /calls/{key}: c.<PC>.<call id> when the PC gave a call id, else the summary event or the recording."""
    if call_id:
        return f"c.{device_id}.{call_id}"
    return f"e.{event_id}" if event_id else f"r.{rec_id}"


def _new_call(device_id: str, call_id: str, user_id: str) -> dict:
    return {"device_id": device_id, "call_id": call_id, "user_id": user_id, "event_id": "", "summary": None, "quality": None,
            "summary_ts": 0, "rec": None, "more_recs": [], "t": None}


def play_window(rec, recs: list) -> tuple[int, int]:
    """(where the playing file starts on the call's time line, its length), both in ms."""
    if rec is None:
        return 0, 0
    starts = [r.start_ms for r in recs if r is not None and r.start_ms]
    off = rec.start_ms - min(starts) if rec.start_ms and starts else 0
    return max(0, off), (rec.duration_s or 0) * 1000 + 2000 if rec.duration_s else 10**12


def main_recording(recs: list) -> tuple:
    """A call with several recording files (ClearSpeak 0.3.7 starts a new one after a pause): the longest complete one
    plays in the player, the others are listed under it in the order they were recorded."""
    if not recs:
        return None, []
    done = [r for r in recs if r.complete]
    main = max(done, key=lambda r: (r.size or 0)) if done else recs[0]
    return main, [r for r in recs if r is not main]


def _finish(c: dict) -> dict:
    """Fills in when, length, app and features from whichever parts arrived."""
    s, rec, t = c["summary"] or {}, c["rec"], c["t"]
    start = _int(s.get("start"))
    if rec is not None and rec.start_ms:
        ts = rec.start_ms
    elif start > 10**12:  # the PC's start time in ms
        ts = start
    elif c["summary_ts"]:
        ts = c["summary_ts"]
    elif rec is not None and rec.created_at:
        ts = int(_aware(rec.created_at).timestamp() * 1000)
    elif t is not None and t.created_at:
        ts = int(_aware(t.created_at).timestamp() * 1000)
    else:
        ts = 0
    secs = _int(s.get("duration_s")) or (rec.duration_s if rec is not None else 0)
    if not secs and t is not None and t.segments:
        secs = max((_int(g.get("end_ms")) for g in t.segments), default=0) // 1000
    pct = s.get("features_pct") if isinstance(s.get("features_pct"), dict) else {}
    apps = s.get("apps") if isinstance(s.get("apps"), list) else []
    c.update(ts=ts, secs=secs, apps=", ".join(str(a) for a in apps if a)[:120],
             f={k: _pct(pct.get(k)) for k in ("nc", "bvc", "accent")}, has_f=bool(pct), voice=str(s.get("accent_voice") or "")[:60],
             mic=str(s.get("mic") or "")[:120], audio=rec is not None and rec.complete, uploading=rec is not None and not rec.complete,
             hold=rec is not None and rec.legal_hold, has_t=t is not None and bool(t.segments),
             key=call_key(c["device_id"], c["call_id"], c["event_id"], rec.id if rec is not None else ""))
    return c


def gather(db, org_id: str, allowed: set[str], start_ms: int, end_ms: int, cap: int = SCAN_CAP) -> tuple[list[dict], bool]:
    """The calls of these people that started in [start_ms, end_ms), newest first, and whether the list stopped at
    `cap` calls (then only the newest are there). Parts are read with a day's margin each side, so a recording
    uploaded the day after its call still finds its summary."""
    lo, hi = start_ms - DAY_MS, end_ms + DAY_MS
    # Filter by person in the database when the set is small enough for one IN list (a team, one agent, a supervisor).
    few = len(allowed) <= 900
    lo_dt, hi_dt = datetime.fromtimestamp(lo / 1000, timezone.utc), datetime.fromtimestamp(hi / 1000, timezone.utc)
    calls: dict = {}

    def slot(device_id, call_id, user_id, alt):
        k = (device_id, call_id) if call_id else alt
        if k not in calls:
            calls[k] = _new_call(device_id, call_id, user_id)
        return calls[k]

    # Summaries first, newest first and capped; where the cap cut the list, the other parts are read from there on.
    q = select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.type == "call.summary", AgentEvent.ts >= lo, AgentEvent.ts < hi)
    if few:
        q = q.where(AgentEvent.user_id.in_(allowed))
    newest = db.scalars(q.order_by(AgentEvent.ts.desc()).limit(cap)).all()
    truncated = len(newest) >= cap
    if truncated:
        start_ms = newest[-1].ts
        lo = start_ms - DAY_MS
    lo_dt = datetime.fromtimestamp(lo / 1000, timezone.utc)
    q = select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.type == "call.quality", AgentEvent.ts >= lo, AgentEvent.ts < hi)
    if few:
        q = q.where(AgentEvent.user_id.in_(allowed))
    for e in list(reversed(newest)) + list(db.scalars(q.order_by(AgentEvent.ts))):
        if e.user_id not in allowed:
            continue
        b = e.body if isinstance(e.body, dict) else {}
        raw = str(b.get("call_id") or "")
        cid = api.safe(raw, 80) if raw else ""  # safe("") is "x": calls without an id must not merge into one
        if e.type == "call.quality" and not cid:
            continue
        c = slot(e.device_id, cid, e.user_id, ("e", e.id))
        if e.type == "call.summary":
            c["summary"], c["summary_ts"], c["event_id"] = b, e.ts, c["event_id"] or e.id
        else:
            c["quality"] = b
    q = select(AgentFile).where(AgentFile.org_id == org_id, AgentFile.kind == "recording",
                                or_(and_(AgentFile.start_ms > 0, AgentFile.start_ms >= lo, AgentFile.start_ms < hi),
                                    and_(AgentFile.start_ms == 0, AgentFile.created_at >= lo_dt, AgentFile.created_at < hi_dt)))
    if few:
        q = q.where(AgentFile.user_id.in_(allowed))
    for f in db.scalars(q):
        if f.user_id in allowed:
            c = slot(f.device_id, f.call_id, f.user_id, ("r", f.id))
            old = c["rec"]
            if old is None or (f.complete and (not old.complete or (f.size or 0) > (old.size or 0))):
                c["rec"] = f
    q = select(Transcript).where(Transcript.org_id == org_id, Transcript.created_at >= lo_dt, Transcript.created_at < hi_dt)
    if few:
        q = q.where(Transcript.user_id.in_(allowed))
    for t in db.scalars(q):
        if t.user_id in allowed:
            slot(t.device_id, t.call_id, t.user_id, ("t", t.id))["t"] = t
    out = [_finish(c) for c in calls.values()]
    out = [c for c in out if start_ms <= c["ts"] < end_ms]
    out.sort(key=lambda c: -c["ts"])
    return out, truncated


def snippet(t: Transcript | None, needle: str) -> dict | None:
    """Where in the transcript the words were said: {at, pre, hit, post} around the first match."""
    if t is None or not needle:
        return None
    n = needle.lower()
    for g in sorted(t.segments or [], key=lambda g: _int(g.get("start_ms"))):
        text = str(g.get("text") or "")
        i = text.lower().find(n)
        if i >= 0:
            pre, post = text[:i], text[i + len(needle):]
            return {"at": _int(g.get("start_ms")) // 1000, "speaker": g.get("speaker", "agent"),
                    "pre": ("..." + pre[-48:].lstrip()) if len(pre) > 48 else pre, "hit": text[i:i + len(needle)],
                    "post": (post[:48].rstrip() + "...") if len(post) > 48 else post}
    return None


def wave(t: Transcript | None, secs: int) -> list[dict]:
    """Bars for the player: how much of each slice of the call someone was speaking (from the transcript's timings),
    and who spoke most. Without a transcript every bar is the same height."""
    segs = (t.segments if t else None) or []
    if not segs:
        return [{"h": 40, "who": ""} for _ in range(BARS)]
    total = max(secs * 1000, max((_int(g.get("end_ms")) for g in segs), default=0), 1)
    step = total / BARS
    cover = [[0.0, 0.0] for _ in range(BARS)]
    for g in segs:
        a, b = _int(g.get("start_ms")), _int(g.get("end_ms"))
        who = 1 if g.get("speaker") == "caller" else 0
        if b <= a:
            continue
        for i in range(max(0, int(a // step)), min(BARS, int(b // step) + 1)):
            lo, hi = i * step, (i + 1) * step
            cover[i][who] += max(0.0, min(b, hi) - max(a, lo)) / step
    out = []
    for i, (ag, ca) in enumerate(cover):
        level = min(1.0, ag + ca)
        vary = ((i * 37) % 11) / 11 * 0.25 if level else 0  # speech is not flat: vary neighbouring bars a little
        out.append({"h": round(18 + 78 * level * (0.75 + vary)), "who": "" if not level else ("caller" if ca > ag else "agent")})
    return out


def audio_wave(rec) -> list[dict] | None:
    """Bars for the player from the recording itself (agent left, caller right): how loud each slice is and which side
    spoke louder. The transcript can miss parts of a call (a part not transcribed, or sent before the server kept every
    part), and bars drawn from it then showed silence where the audio has speech. Worked out once per recording and
    kept in data/cache/bars; None when the file cannot be read (then the transcript's bars are used)."""
    import array
    import json
    import math
    import wave as wavmod
    from pathlib import Path
    if rec is None or not rec.complete or not rec.path or rec.fmt != "wav":
        return None
    cache = api.data_dir() / "cache" / "bars" / f"{rec.id}.json"
    try:
        return json.loads(cache.read_text())
    except (OSError, ValueError):
        pass
    try:
        with wavmod.open(str(Path(rec.path)), "rb") as w:
            ch, n, width = w.getnchannels(), w.getnframes(), w.getsampwidth()
            if width != 2 or n == 0:
                return None
            per = max(1, n // BARS)
            win = max(1, min(per, w.getframerate() // 10))  # 0.1 s slices: a few per bar, not the whole file
            looks = max(1, min(24, per // win))
            levels = []
            for b in range(BARS):
                side = [0.0, 0.0]
                for k in range(looks):
                    w.setpos(min(n - 1, b * per + k * (per // looks)))
                    a = array.array("h", w.readframes(win))
                    for c in range(min(ch, 2)):
                        x = a[c::ch][::2]
                        if x:  # the loudest slice: a bar with any speech in it shows it
                            side[c] = max(side[c], math.sqrt(sum(v * v for v in x) / len(x)) / 32768)
                levels.append((side[0], side[1]))
    except Exception:  # a damaged file (the wave module even raises a bare RuntimeError) must not break the page
        return None
    out = []
    for i, (ag, ca) in enumerate(levels):
        loud = max(ag, ca)
        db = 20 * math.log10(loud) if loud > 0 else -120.0
        level = min(1.0, max(0.0, (db + 55) / 45))  # -55 dBFS (silence) .. -10 dBFS (loud speech)
        out.append({"h": round(18 + 78 * level), "who": "" if level < 0.15 else ("caller" if ca > ag else "agent")})
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(out))
    except OSError:
        pass
    return out


def call_form(db, org_id: str, device_id: str, call_id: str) -> dict | None:
    """The newest form for this call (`call.form` events from the PC or this server; a failed fill does not hide the one
    before it, and a checked form replaces the model's: askmodel.pick_form), as rows of (label, value) for the page,
    or None."""
    q = select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.device_id == device_id, AgentEvent.type == "call.form")
    ev, note = askmodel.pick_form(db.scalars(q.where(AgentEvent.body["call_id"].as_string() == call_id).order_by(AgentEvent.ts.desc()).limit(20)).all())
    if not ev or not isinstance(ev.body, dict):
        return None
    b = ev.body
    fields = b.get("fields") if isinstance(b.get("fields"), dict) else {}
    questions = [f for f in (b.get("form") or []) if isinstance(f, dict) and f.get("key")] or [{"key": k, "label": k} for k in fields]
    rows = []
    for f in questions[:pol.FORM_MAX]:
        v = fields.get(f["key"])
        v = ", ".join(str(x) for x in v) if isinstance(v, list) else ("" if v is None else str(v))
        rows.append({"label": str(f.get("label") or f["key"])[:80], "value": v[:500], "asked": str(f["key"]).startswith("ask_")})
    return {"rows": rows, "reviewed": bool(b.get("reviewed")), "status": str(b.get("status") or ""), "model": str(b.get("model") or "")[:60],
            "error": str(b.get("error") or "")[:200], "ts": ev.ts, "source": "server" if b.get("source") == "server" else "pc", "note": note}


def form_for(db, org, user_id: str) -> list[dict]:
    """The questions this person's policy asks (a team's beat the organisation's), else the built-in form."""
    fields = pol.effective(db, org, user_id)[0].get("settings", {}).get(pol.FORM_FIELDS) if org else None
    return pol.clean_form(fields) or list(pol.FORM_EXAMPLE) if isinstance(fields, list) else list(pol.FORM_EXAMPLE)


def register(app, h) -> None:
    def scope(db, admin):
        allowed = set(roles.users_in_scope(db, admin))
        nm = {u.id: u.name for u in db.scalars(select(User).where(User.org_id == admin.org_id))}
        tmap = {u: t for u, t in db.execute(select(UserTeam.user_id, UserTeam.team_id).join(User, User.id == UserTeam.user_id)
                                            .where(User.org_id == admin.org_id))}
        teams = {t.id: t.name for t in db.scalars(select(Team).where(Team.org_id == admin.org_id).order_by(Team.name))}
        limit = roles.team_filter(db, admin)
        team_choices = {k: v for k, v in teams.items() if limit is None or k in limit}
        return allowed, nm, tmap, teams, team_choices

    @app.get("/calls", response_class=HTMLResponse)
    def calls_page(request: Request, user: str = "", team: str = "", days: int = 7, since: str = "", until: str = "", has: str = "",
                   min_s: int = 0, q: str = "", export: int = 0, msg: str = "", error: str = "", short: int = 0):
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        allowed, nm, tmap, teams, team_choices = scope(db, admin)
        now = datetime.now(timezone.utc)
        days = max(1, min(days, MAX_DAYS))
        custom = bool(since or until)

        day = parse_day  # whole days in the site's time zone

        if custom:  # dates from an older /recordings link: whole days, site time
            start = day(since, midnight(local_now().date() - timedelta(days=7)))
            end = day(until, now) + timedelta(days=1) if until else now + timedelta(minutes=1)
            start = max(start, end - timedelta(days=MAX_DAYS))
        else:
            start, end = now - timedelta(days=days), now + timedelta(minutes=1)
        who = allowed
        if user:
            who = who & {user}
        elif team:
            who = {u for u in who if tmap.get(u) == team}
        calls, truncated = gather(db, admin.org_id, who, int(start.timestamp() * 1000), int(end.timestamp() * 1000))
        needle = q.strip()
        min_s = max(0, min_s)
        rows, shorts = [], 0
        for c in calls:
            if user and c["user_id"] != user or team and tmap.get(c["user_id"]) != team or min_s and c["secs"] < min_s:
                continue
            # A misdial (the PC's summary gives its length): left out unless asked for. Without a summary the length is a guess.
            if not short and c["summary"] is not None and c["secs"] < SHORT_CALL_S:
                shorts += 1
                continue
            if (has == "any" and not (c["audio"] or c["has_t"]) or has == "audio" and not c["audio"]
                    or has == "transcript" and not c["has_t"] or has == "none" and (c["audio"] or c["has_t"] or c["uploading"])):
                continue
            if needle:
                c["hit"] = snippet(c["t"], needle)
                if not c["hit"]:
                    continue
            c["person"], c["team"] = nm.get(c["user_id"], "?"), teams.get(tmap.get(c["user_id"], ""), "")
            rows.append(c)
        if export:
            h.audit(db, request, admin, "calls_export", "calls", "", rows=len(rows), q=needle[:80])
            db.close()
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow([f"start ({tz_label()})", "agent", "team", "seconds", "call app", "noise %", "background voices %", "accent %", "accent voice",
                        "microphone", "recording", "transcript", "protected from deletion"])
            for c in rows:
                w.writerow([local_ms(c["ts"]).strftime("%Y-%m-%d %H:%M:%S") if c["ts"] else "",
                            c["person"], c["team"], c["secs"], c["apps"], round(c["f"]["nc"]), round(c["f"]["bvc"]), round(c["f"]["accent"]),
                            c["voice"], c["mic"], "yes" if c["audio"] else ("uploading" if c["uploading"] else "no"),
                            "yes" if c["has_t"] else "no", "yes" if c["hold"] else "no"])
            return Response(buf.getvalue(), media_type="text/csv",
                            headers={"Content-Disposition": f'attachment; filename="clearspeak-calls-{now.strftime("%Y%m%d")}.csv"'})
        people = sorted(((u, nm.get(u, "?")) for u in allowed if u in nm), key=lambda x: x[1].lower())
        lengths = LENGTHS if min_s in dict(LENGTHS) else LENGTHS + ((min_s, f"Over {min_s} s"),)
        tx_ok = asr.available() and admin.role != "auditor"
        for c in rows[:MAX_ROWS]:  # what the Transcribe button of each row shows
            j = asr.JOBS.get(c["key"]) if c.get("call_id") else None
            c["tx"] = ("running" if j and j["started"] else "queued" if j else
                       "" if not (tx_ok and c["audio"] and c.get("call_id")) else
                       "need" if asr.needs_it(c["t"].segments if c["t"] else None, [c["rec"]]) else "again")
        tx_need = [c["key"] for c in rows[:MAX_ROWS] if c.get("tx") == "need"]
        return h.page(request, "ui2_calls.html", {
            "tx_ok": tx_ok, "tx_need": tx_need, "tx_busy": any(c.get("tx") in ("running", "queued") for c in rows[:MAX_ROWS]),
            "tx_why": "" if tx_ok else asr.why_not(), "back": str(request.url.path) + (f"?{request.url.query}" if request.url.query else ""),
            "_s": s, "rows": rows[:MAX_ROWS], "more": max(0, len(rows) - MAX_ROWS), "total": len(rows), "people": people,
            "teams": team_choices, "f": {"user": user, "team": team, "days": days, "has": has, "min_s": min_s, "q": needle, "since": since,
                                         "until": until, "custom": custom, "since_iso": start.strftime("%Y-%m-%d"),
                                         "until_iso": ((end - timedelta(days=1)) if until else now).strftime("%Y-%m-%d"), "start": start.strftime("%d %b %Y"),
                                         "end": ((end - timedelta(days=1)) if until else now).strftime("%d %b %Y")},
            "periods": PERIODS, "has_opts": HAS, "lengths": lengths, "keep_days": settings.keep_recordings_days,
            "msg": msg, "error": error, "initials": initials, "truncated": truncated, "scan_cap": SCAN_CAP,
            "short": short, "shorts": shorts, "short_s": SHORT_CALL_S})

    @app.get("/calls/{key:path}", response_class=HTMLResponse)
    def call_page(key: str, request: Request, q: str = "", msg: str = "", error: str = ""):
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        allowed, nm, tmap, teams, _ = scope(db, admin)
        kind, _, rest = key.partition(".")
        c = None
        if kind == "c" and "." in rest:
            dev, _, cid = rest.partition(".")
            c = _new_call(dev, cid, "")
            q_ev = select(AgentEvent).where(AgentEvent.org_id == admin.org_id, AgentEvent.device_id == dev,
                                            AgentEvent.type.in_(["call.summary", "call.quality"])).order_by(AgentEvent.ts)
            evs = db.scalars(q_ev.where(AgentEvent.body["call_id"].as_string() == cid)).all()
            if not evs:  # the PC's own id had characters the list cleans (api.safe), as recordings and transcripts do
                evs = [e for e in db.scalars(q_ev) if isinstance(e.body, dict) and e.body.get("call_id")
                       and api.safe(str(e.body["call_id"]), 80) == cid]
            for e in evs:
                c["user_id"] = e.user_id
                if e.type == "call.summary":
                    c["summary"], c["summary_ts"], c["event_id"] = e.body or {}, e.ts, e.id
                else:
                    c["quality"] = e.body or {}
            recs = db.scalars(select(AgentFile).where(AgentFile.org_id == admin.org_id, AgentFile.device_id == dev,
                                                      AgentFile.kind == "recording", AgentFile.call_id == cid)
                              .order_by(AgentFile.start_ms, AgentFile.created_at)).all()
            c["rec"], c["more_recs"] = main_recording(recs)
            c["t"] = db.scalar(select(Transcript).where(Transcript.org_id == admin.org_id, Transcript.device_id == dev,
                                                        Transcript.call_id == cid))
            c["form"] = call_form(db, admin.org_id, dev, cid) if call_form_enabled(admin.org_id) else None
            c["user_id"] = c["user_id"] or (c["rec"].user_id if c["rec"] else "") or (c["t"].user_id if c["t"] else "")
            if not (c["summary"] or c["quality"] or c["rec"] or c["t"]):
                c = None
        elif kind == "e":
            e = db.get(AgentEvent, rest)
            if e and e.org_id == admin.org_id and e.type == "call.summary":
                c = _new_call(e.device_id, "", e.user_id)
                c["summary"], c["summary_ts"], c["event_id"] = e.body or {}, e.ts, e.id
        elif kind == "r":
            f = db.get(AgentFile, rest)
            if f and f.org_id == admin.org_id and f.kind == "recording" and f.user_id in allowed:
                if f.call_id:
                    db.close()
                    qs = request.url.query
                    return RedirectResponse(f"/calls/{call_key(f.device_id, f.call_id)}" + (f"?{qs}" if qs else ""), status_code=303)
                c = _new_call(f.device_id, "", f.user_id)
                c["rec"] = f
        if c is None or c["user_id"] not in allowed:
            h.deny(db, "No such call, or it is not one of your teams' calls.")
        recs_all = [c["rec"], *c.get("more_recs", [])] if c.get("rec") else []
        c = _finish(c)
        org = db.get(Org, admin.org_id)
        pset = pol.effective(db, org, c["user_id"])[0].get("settings", {}) if org else {}
        dev = db.get(Device, c["device_id"])
        rights = roles.rights(db, admin)
        if c["t"] and c["t"].segments and c.get("call_id") and admin.role != "auditor":
            askmodel.warm(key, list(c["t"].segments))  # a head start for "Ask about this call"
        segs = [{"at": _int(g.get("start_ms")) // 1000, "ms": _int(g.get("start_ms")), "speaker": "caller" if g.get("speaker") == "caller" else "agent",
                 "parts": str(g.get("text") or "").split("[masked]")} for g in (c["t"].segments if c["t"] else [])]
        segs.sort(key=lambda g: g["ms"])  # transcripts stored before the server sorted them
        # Lines are on the whole call's time line; the player plays one file of it. A line jumps to its place in that
        # file, and lines of the call's other files are not links.
        # A call recorded in several files plays as one: the files joined on the call's time line (wavmix.joined),
        # so every transcript line is a link into it. Parts still arriving, or not WAV, are listed one by one.
        whole, bars = False, None
        if parts := wavmix.call_parts(recs_all):
            dst = api.data_dir() / "cache" / "joined" / wavmix.joined_name(recs_all)
            try:
                wavmix.joined(parts, dst)
                whole = True
                bars = audio_wave(SimpleNamespace(id=dst.stem, complete=True, path=str(dst), fmt="wav"))
            except (OSError, ValueError, struct.error):
                pass
        off, dur = (0, 10**12) if whole else play_window(c["rec"], recs_all)
        for g in segs:
            p = g["ms"] - off
            g["play"] = round(p / 1000, 2) if c["rec"] and -1000 <= p <= dur else None
        return h.page(request, "ui2_call.html", {
            "_s": s, "c": c, "person": nm.get(c["user_id"], "?"), "pinit": initials(nm.get(c["user_id"], "?")),
            "team": teams.get(tmap.get(c["user_id"], ""), ""), "segs": segs, "whole": whole,
            "bars": bars or audio_wave(c["rec"]) or wave(c["t"], c["secs"]), "q": q.strip(),
            "quality": c["quality"] or {}, "pc": (dev.device_code[:9] if dev else ""), "rights": rights, "can_manage": roles.can_manage(admin),
            "can_delete": "delete" in rights and admin.role != "auditor", "pol_rec": pset.get("recording", "never"),
            "pol_tr": bool(pset.get("transcript_upload", False)), "pol_mask": bool(pset.get("transcript_mask", False)), "pol_form": bool(pset.get("form_upload", False)),
            "pol_form_on": pset.get("call_form", "agent") != "off", "form": c.get("form"), "key": key,
            "can_fill": bool(dev and dev.status == "active" and c.get("call_id")) and admin.role != "auditor", "types": pol.FORM_TYPES,
            "can_srv": bool(c.get("call_id") and c["t"] and c["t"].segments) and admin.role != "auditor",
            "asr": _asr_state(key, c, recs_all, bool(pset.get("transcript_upload", False)), admin),
            "show_call_form": call_form_enabled(admin.org_id), "srv_model": askmodel.available(), "model_dir": str(askmodel.model_dir().resolve()), "running": ({"secs": int(time.time() - job["started"])} if (job := askmodel.JOBS.get(key)) else None), "msg": msg, "error": error})

    def _asr_state(key: str, c: dict, recs: list, pol_tr: bool, admin) -> dict:
        """What the call page shows about transcribing this call on the server."""
        segs = c["t"].segments if c.get("t") else None
        return {"can": bool(c.get("call_id") and recs and pol_tr) and admin.role != "auditor",
                "ready": asr.available(), "why": asr.why_not(), "dir": str(asr.model_dir().resolve()),
                "needed": asr.needs_it(segs, recs), "server": any(isinstance(g, dict) and g.get("src") == "server" for g in (segs or [])),
                "cover": round(100 * asr.coverage(segs, recs)),
                "running": ({"secs": int(time.time() - (j["started"] or j["queued"])), "ahead": asr.waiting_before(key),
                            "queued": not j["started"]} if (j := asr.JOBS.get(key)) else None),
                "error": asr.LAST.get(key, "")}

    def _back(path: str, msg: str = "", error: str = ""):
        """Back to the page the admin came from, its filters kept."""
        q = "&".join(f"{k}={quote(v)}" for k, v in (("msg", msg), ("error", error)) if v)
        return RedirectResponse(path + (("&" if "?" in path else "?") + q if q else ""), status_code=303)

    @app.post("/calls-transcribe")
    async def call_transcribe(request: Request):
        """Transcribes calls' recordings with this server's own speech-to-text model, replacing a missing or partial
        transcript: one call (its page) or several (the Calls list). They wait in one queue and run one after another
        in the background; the pages show how far it got."""
        form = await request.form()
        s, r = org_session(h, request, str(form.get("csrf", "")))
        if r:
            return r
        db, admin, _ = s
        try:
            keys = [str(k) for k in form.getlist("key")][:200]
            back = str(form.get("back", ""))
            if not (back.startswith("/calls") and "//" not in back and "\\" not in back):
                back = f"/calls/{keys[0]}" if len(keys) == 1 else "/calls"
            if admin.role == "auditor" or not keys:
                h.deny(db, "No such call, or you cannot change it.")
            if not asr.available():
                return _back(back, error=f"Speech-to-text is not ready on this server: {asr.why_not()}.")
            allowed = scope(db, admin)[0]
            org = db.get(Org, admin.org_id)
            from ..db import SessionLocal

            started, skipped, why = 0, 0, ""
            for key in keys:
                kind, _, rest = key.partition(".")
                dev_id, _, cid = rest.partition(".")
                dev = db.get(Device, dev_id) if kind == "c" and cid else None
                if not dev or dev.org_id != admin.org_id:
                    if len(keys) == 1:
                        h.deny(db, "No such call, or you cannot change it.")
                    skipped += 1
                    continue
                recs = db.scalars(select(AgentFile).where(AgentFile.org_id == admin.org_id, AgentFile.device_id == dev.id,
                                                          AgentFile.kind == "recording", AgentFile.call_id == cid)).all()
                user_id = recs[0].user_id if recs else dev.user_id
                if user_id not in allowed:
                    if len(keys) == 1:
                        h.deny(db, "No such call, or it is not one of your teams' calls.")
                    skipped += 1
                    continue
                if not any(x.complete and x.fmt == "wav" for x in recs):
                    skipped, why = skipped + 1, "no complete recording on this server"
                    continue
                if not pol.effective(db, org, user_id)[0].get("settings", {}).get("transcript_upload", False):
                    skipped, why = skipped + 1, "transcripts are off in the person's policy (Policies > Recording)"
                    continue
                if asr.start_job(key, admin.org_id, dev.id, user_id, cid, SessionLocal):
                    started += 1
                    h.audit(db, request, admin, "server_transcribe_call", "device", dev.id, call_id=cid)
            if len(keys) == 1:
                if started:
                    return _back(back, "This server is transcribing the call. A 10-minute call takes about 1 to 3 minutes; the page refreshes itself.")
                if why:
                    return _back(back, error=f"Not transcribed: {why}.")
                return _back(back, "This call is already being transcribed. The page refreshes itself.")
            more = f" {skipped} skipped ({why})." if skipped and why else (f" {skipped} skipped." if skipped else "")
            return _back(back, f"{started} call{'s' if started != 1 else ''} queued for transcription on this server; they run one after "
                              f"another (about 1 to 3 minutes per 10-minute call).{more}")
        finally:
            db.close()

    @app.post("/calls-form/fill")
    async def call_form_fill(request: Request):
        """Asks the agent's PC to fill this call's form (its model runs there, on the full transcript) and send it."""
        form = await request.form()
        s, r = org_session(h, request, str(form.get("csrf", "")))
        if r:
            return r
        db, admin, _ = s
        if not call_form_enabled(admin.org_id):
            h.deny(db, "Call insights are not available for this organisation.")
        try:
            return _fill(db, admin, request, str(form.get("key", "")), form)
        finally:
            db.close()

    def asked_questions(form) -> list | None:
        """The questions typed in "Ask about this call" (empty rows skipped), checked like the Call form page's; their
        keys start with ask_ so they never replace a question of the form. None when one is not valid."""
        labels, types = form.getlist("ask_label"), form.getlist("ask_type")
        opts, descs = form.getlist("ask_options"), form.getlist("ask_description")
        rows, taken = [], set()
        for i, label in enumerate(labels):
            label = " ".join(str(label).split())
            if not label:
                continue
            key = pol.form_key("ask " + label, taken)
            taken.add(key)
            options = [o.strip() for o in str(opts[i] if i < len(opts) else "").replace("\n", ",").split(",") if o.strip()]
            rows.append({"key": key, "label": label, "type": str(types[i]) if i < len(types) else "text", "options": options,
                         "description": str(descs[i]) if i < len(descs) else ""})
        return pol.clean_form(rows)

    def _fill(db, admin, request, key: str, form):
        back = f"/calls/{key}"
        kind, _, rest = key.partition(".")
        dev_id, _, cid = rest.partition(".")
        if kind != "c" or not cid or admin.role == "auditor":
            return h.go(back, error="This call cannot be filled from here.")
        allowed = set(roles.users_in_scope(db, admin))
        dev = db.get(Device, dev_id)
        if not dev or dev.org_id != admin.org_id or dev.user_id not in allowed:
            h.deny(db, "No such call, or it is not one of your teams' calls.")
        asked = asked_questions(form)
        if asked is None:
            return h.go(back, error="Each question needs its words, and a list question its answers (comma-separated). Nothing was sent.")
        if str(form.get("where", "")) == "server":
            return _fill_here(db, admin, request, key, dev, cid, asked)
        if dev.status != "active":
            return h.go(back, error="This PC is no longer active.")
        rec = db.scalar(select(AgentFile).where(AgentFile.org_id == admin.org_id, AgentFile.device_id == dev.id,
                                                AgentFile.kind == "recording", AgentFile.call_id == cid))
        start_ms = rec.start_ms if rec and rec.start_ms else 0
        if not start_ms:
            ev = db.scalars(select(AgentEvent).where(AgentEvent.org_id == admin.org_id, AgentEvent.device_id == dev.id,
                                                     AgentEvent.type == "call.summary",
                                                     AgentEvent.body["call_id"].as_string() == cid)).first()
            if ev and isinstance(ev.body, dict):
                try:
                    start_ms = int(ev.body.get("start") or 0)
                except (TypeError, ValueError):
                    start_ms = 0
        args = {"call_id": cid, "start_ms": start_ms}
        if asked:
            args["fields"] = asked
        api.queue_command(db, dev, "fill_form", args, admin, hours=24)
        db.commit()
        h.audit(db, request, admin, "command_fill_form", "device", dev.id, call_id=cid, asked=len(asked))
        more = f" with your {len(asked)} question{'s' if len(asked) != 1 else ''}" if asked else ""
        return h.go(back, f"Asked the agent's PC to fill this call's form{more}. It appears here in a few minutes (the PC fills it between calls; refresh the page).")

    def _fill_here(db, admin, request, key: str, dev, cid: str, asked: list):
        """Fills the form (and the questions asked) with this server's own model, from the transcript stored here."""
        back = f"/calls/{key}"
        if not askmodel.available():
            return h.go(back, error=f"The form model is not installed on this server: put the form_model folder (llama-server.exe "
                                    f"and the .gguf) at {askmodel.model_dir().resolve()}. The agent's PC can still fill it.")
        t = db.scalar(select(Transcript).where(Transcript.org_id == admin.org_id, Transcript.device_id == dev.id, Transcript.call_id == cid))
        if not t or not t.segments:
            return h.go(back, error="This server has no transcript of this call to read. The agent's PC can still fill it from its own copy.")
        if key in askmodel.JOBS:
            return h.go(back, "This call is already being read. Refresh the page in a minute.")
        org = db.get(Org, admin.org_id)
        q = select(AgentEvent).where(AgentEvent.org_id == admin.org_id, AgentEvent.device_id == dev.id, AgentEvent.type == "call.form")
        before = askmodel.pick_form(db.scalars(q.where(AgentEvent.body["call_id"].as_string() == cid).order_by(AgentEvent.ts.desc()).limit(20)).all())[0]
        before = before.body if before and isinstance(before.body, dict) else None
        if asked:  # only the questions asked (quick); the form's answers it had are kept
            fields = asked
        else:
            fields = form_for(db, org, t.user_id or dev.user_id)
        from ..db import SessionLocal

        askmodel.start_job(key, dev, cid, fields, asked, list(t.segments), SessionLocal, before)
        h.audit(db, request, admin, "server_fill_form", "device", dev.id, call_id=cid, asked=len(asked))
        more = f" for your {len(asked)} question{'s' if len(asked) != 1 else ''}" if asked else ""
        return h.go(back, f"This server is reading the call{more}. A long call takes a minute or two the first time; the next "
                          "question about it is quicker. This page refreshes itself.")

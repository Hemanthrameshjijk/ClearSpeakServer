"""A person's history: everything that happened, newest first, for the History section of the person report.

From the PC: calls, pre-shift checks, hearing dose, errors and warnings, ClearSpeak started / closed, the PC connecting
(with its name, Windows user and version), log files sent. Seen by the server: problems the PC reported starting and
being fixed, ClearSpeak updated to a new version, an update that failed, the PC enrolled. Done by admins (owner only, as
the Audit log): rules changed, live listening, recordings played or downloaded, licences, team moves, messages."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import or_, select

from ..models import AuditLog, Device, License
from ..ui2.common import local_ms
from . import problems
from .models import AgentEvent, AgentFile

# Filter tabs: key -> label. "admin" is shown to the owner only.
KINDS = {"calls": "Calls", "problems": "Errors and problems", "checks": "Checks and hearing", "app": "App and PC", "admin": "Admin actions"}
TYPES = ("call.summary", "preshift", "exposure", "inventory", "app.version", "app.uninstalled", "update.failed", *problems.HISTORY_TYPES)
MAX_ROWS = 5000


def _ms(d: datetime) -> int:
    return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp() * 1000)


def _mmss(secs: float) -> str:
    s = int(secs or 0)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}" if s >= 3600 else f"{s // 60}:{s % 60:02d}"


def _num(v, unit=""):
    try:
        return f"{float(v):.0f}{unit}"
    except (TypeError, ValueError):
        return ""


def build(db, admin, user_id: str, since_ms: int, owner: bool, with_cap: bool = False):
    """Every entry for this person since `since_ms`, newest first: {"ts", "kind", "level", "title", "detail", "href", "day"}.
    level: ok (green), bad (red), warn (yellow), info (grey). "day" is the day heading in the site's time zone.
    The PC's events are read newest first up to MAX_ROWS: with `with_cap` it answers (entries, True when that cap was hit,
    so older events of the period are missing and the page says so)."""
    org_id = admin.org_id
    out: list[dict] = []

    def add(ts, kind, level, title, detail="", href=""):
        out.append({"ts": int(ts), "kind": kind, "level": level, "title": title, "detail": detail, "href": href})

    evs = list(db.scalars(select(AgentEvent).where(AgentEvent.org_id == org_id, AgentEvent.user_id == user_id, AgentEvent.ts >= since_ms,
                                                   AgentEvent.type.in_(TYPES)).order_by(AgentEvent.ts.desc()).limit(MAX_ROWS + 1)))
    capped = len(evs) > MAX_ROWS
    evs = evs[:MAX_ROWS]
    evs.reverse()
    call_ids = [str((e.body or {}).get("call_id") or "") for e in evs if e.type == "call.summary"]
    recs = {}
    if call_ids:
        for f in db.scalars(select(AgentFile).where(AgentFile.org_id == org_id, AgentFile.kind == "recording", AgentFile.complete.is_(True),
                                                     AgentFile.call_id.in_([c for c in call_ids if c][:2000]))):
            recs[f.call_id] = f.id
    started: dict[str, tuple[int, dict]] = {}  # device -> the open problem (start ms, words)
    for e in evs:
        b = e.body if isinstance(e.body, dict) else {}
        if e.type == "call.summary":
            pct = b.get("features_pct") or {}
            bits = [", ".join(str(a) for a in (b.get("apps") or []) if a)[:80]]
            bits.append("noise " + (_num(pct.get("nc"), "%") or "-"))
            bits.append("background voices " + (_num(pct.get("bvc"), "%") or "-"))
            acc = _num(pct.get("accent"), "%")
            bits.append("accent " + (acc or "-") + (f" ({b.get('accent_voice')})" if b.get("accent_voice") and acc not in ("", "0%") else ""))
            if b.get("mic"):
                bits.append("mic " + str(b["mic"])[:60])
            side = [f"{label.lower()} {_num(pct.get(k), '%')}" for _, k, label in problems.SPEAKER_FEATURES if _num(pct.get(k))]
            if side:
                bits.append("caller side: " + ", ".join(side))
            rec = recs.get(str(b.get("call_id") or ""))
            from ..ui2.calls import call_key  # the call page: transcript, recording, insights

            add(e.ts, "calls", "info", f"Call, {_mmss(float(b.get('duration_s') or 0))}" + (" (recorded)" if rec else ""),
                " · ".join(x for x in bits if x), f"/calls/{call_key(e.device_id, str(b.get('call_id') or ''), event_id=e.id)}")
        elif e.type == "preshift":
            v = str(b.get("verdict") or "").lower()
            level = "ok" if v in ("good", "ok", "pass", "ready") else ("bad" if v in ("fail", "failed", "bad") else "warn")
            bits = [f"speech {_num(b.get('speech_db'), ' dB')}" if _num(b.get("speech_db")) else "",
                    f"noise {_num(b.get('noise_db'), ' dB')}" if _num(b.get("noise_db")) else "",
                    f"clipping {_num(b.get('clipping_pct'), '%')}" if _num(b.get("clipping_pct")) else "",
                    "accent ready" if b.get("accent_ready") is True else ("accent not ready (PC too slow)" if b.get("accent_ready") is False else "")]
            add(e.ts, "checks", level, f"Pre-shift check: {v.capitalize() or '?'}", " · ".join(x for x in bits if x))
        elif e.type == "exposure":
            try:
                dose = float(b.get("dose_pct") or 0)
            except (TypeError, ValueError):
                continue
            bits = [f"{_num(b.get('listen_minutes'))} min of call audio" if _num(b.get("listen_minutes")) else ""]
            if b.get("shocks_blocked"):
                bits.append(f"{_num(b.get('shocks_blocked'))} loud sounds blocked")
            add(e.ts, "checks", "warn" if dose >= 80 else "info", f"Hearing dose {dose:.0f}% of the safe daily limit", " · ".join(x for x in bits if x))
        elif e.type == "error":
            w = problems.event(b)
            if w["level"] == problems.INFO:
                add(e.ts, "app", "info", w["title"], w["why"])
            else:
                add(e.ts, "problems", w["level"], w["title"], w["why"] + (f" · Fix: {w['fix']}" if w["fix"] else ""))
        elif e.type in ("status.problem", "status.cleared"):
            prev = started.pop(e.device_id, None)
            if e.type == "status.cleared":
                w = problems.status(str(b.get("problem") or ""), str(b.get("state") or ""))
                lasted = f"after {problems.took(e.ts - prev[0])}" if prev else ""
                add(e.ts, "problems", "ok", f"Fixed: {w['title']}", lasted)
            else:
                w = problems.status(str(b.get("problem") or ""), str(b.get("state") or ""))
                started[e.device_id] = (e.ts, w)
                add(e.ts, "problems", w["level"], f"Problem started: {w['title']}", w["why"] + (f" · Fix: {w['fix']}" if w["fix"] else ""))
        elif e.type == "inventory":
            bits = [str(b.get(k) or "")[:80] for k in ("hostname", "windows_user", "os", "cpu")]
            if b.get("ram_mb"):
                bits.append(f"{_num(float(b['ram_mb']) / 1024)} GB RAM" if _num(b.get("ram_mb")) else "")
            add(e.ts, "app", "info", f"ClearSpeak {b.get('app_version') or ''} connected to this server".replace("  ", " "),
                " · ".join(x for x in bits if x))
        elif e.type == "app.version":
            add(e.ts, "app", "ok", f"ClearSpeak updated to {b.get('to') or '?'}", f"was {b.get('from') or '?'}")
        elif e.type == "app.uninstalled":
            add(e.ts, "app", "warn", "ClearSpeak was uninstalled from this PC", "The seat is free again; installing ClearSpeak again brings the PC back.")
        elif e.type == "update.failed":
            add(e.ts, "problems", "bad", f"Update to {b.get('version') or 'a new version'} failed", str(b.get("error") or "no reason sent"))

    devs = list(db.scalars(select(Device).where(Device.org_id == org_id, Device.user_id == user_id)))
    for d in devs:
        if d.activated_at and _ms(d.activated_at) >= since_ms:
            add(_ms(d.activated_at), "app", "ok", "PC enrolled", f"PC {d.device_code[:9]}…")
    since_dt = datetime.fromtimestamp(since_ms / 1000, timezone.utc)
    for f in db.scalars(select(AgentFile).where(AgentFile.org_id == org_id, AgentFile.user_id == user_id, AgentFile.kind == "log",
                                                 AgentFile.created_at >= since_dt).limit(500)):
        add(_ms(f.created_at), "app", "info", f"PC log sent ({f.day})", f.name)

    if owner:
        from ..ui2 import auditlog

        dev_ids = [d.id for d in devs]
        lic_ids = list(db.scalars(select(License.id).where(License.user_id == user_id)))
        file_ids = list(db.scalars(select(AgentFile.id).where(AgentFile.user_id == user_id, AgentFile.created_at >= since_dt).limit(2000)))
        conds = [(AuditLog.target_type == "user") & (AuditLog.target_id == user_id), AuditLog.action == "policy_save"]
        if dev_ids:
            conds.append((AuditLog.target_type == "device") & AuditLog.target_id.in_(dev_ids))
        if lic_ids:
            conds.append((AuditLog.target_type == "license") & AuditLog.target_id.in_(lic_ids))
        if file_ids:
            conds.append((AuditLog.target_type == "agent_file") & AuditLog.target_id.in_(file_ids))
        rows = [r for r in db.scalars(select(AuditLog).where(AuditLog.org_id == org_id, AuditLog.ts >= since_dt, or_(*conds))
                                      .order_by(AuditLog.id.desc()).limit(1000))
                if r.action != "policy_save" or (r.detail or {}).get("scope_id") == user_id]
        for x in auditlog.describe(db, rows):
            r = x["row"]
            level = "bad" if x["cat"] == "delete" else "info"
            add(_ms(r.ts), "admin", level, f"{x['who']} {x['verb']} {x['target']}".strip(), x["detail"])

    if capped and evs:  # entries older than the oldest event read would look complete but are not: leave them out too
        oldest = evs[0].ts
        out = [x for x in out if x["ts"] >= oldest]
    out.sort(key=lambda x: -x["ts"])
    for x in out:
        x["day"] = local_ms(x["ts"]).strftime("%A %d %B %Y")
    return (out, capped) if with_cap else out

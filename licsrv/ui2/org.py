"""ui2 pages: Settings and Server (see licsrv/ui2/__init__.py).

Settings shows only what the server really has: the signed-in person's account and password, the organisation (its name
comes from ClearSpeak Cloud), the settings agents' PCs get at check-in (offline days, message to every agent), the sign-in
rules (from the server's settings) and how long data is kept. Server is read-only: version, address, uptime of this
process, database, data folder and disk, stored files, background workers, the Cloud link and the HTTPS certificate."""

from __future__ import annotations

import platform
import shutil
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select, text

from .. import agent_api, service
from ..agent2 import roles
from ..agent2.models import AgentEvent, AgentFile, Release, Transcript
from ..config import settings
from ..models import CloudLink, Org
from ..onprem.link import VERSION
from .common import org_session

STARTED = datetime.now(timezone.utc)  # when this server process started (the module loads at start)


def human(n: int | float | None) -> str:
    n = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def ago(delta: timedelta) -> str:
    s = int(delta.total_seconds())
    if s >= 86400:
        d = s // 86400
        return f"{d} day{'s' if d != 1 else ''}"
    if s >= 3600:
        return f"{s // 3600} h {s % 3600 // 60} min"
    return f"{max(s // 60, 0)} min"


def _aware(d):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def _database(db) -> dict:
    url = settings.database_url
    kind = url.split(":", 1)[0].split("+", 1)[0]
    out = {"kind": {"sqlite": "SQLite", "postgresql": "PostgreSQL"}.get(kind, kind), "size": None, "where": ""}
    if kind == "sqlite":
        path = url.split("///", 1)[1] if "///" in url else ""
        if path and Path(path).exists():
            out["size"], out["where"] = Path(path).stat().st_size, str(Path(path).resolve())
        else:
            out["where"] = path or "in memory"
    elif kind == "postgresql":
        try:
            out["size"] = db.scalar(text("select pg_database_size(current_database())"))
        except Exception:  # noqa: BLE001 - the size is extra information only
            db.rollback()
        out["where"] = url.split("@", 1)[-1].split("?", 1)[0]  # host and database only, never the password
    return out


def _certificate(path: Path) -> dict | None:
    """The HTTPS certificate install.ps1 keeps next to the data folder (tls-cert.pem), if it is there."""
    if not path.exists():
        return None
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        cert = x509.load_pem_x509_certificate(path.read_bytes())
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = []
        until = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        return {"name": ", ".join(names) or (cn[0].value if cn else ""), "until": until, "self_signed": cert.issuer == cert.subject,
                "days": (until - datetime.now(timezone.utc)).days, "path": str(path)}
    except Exception as e:  # noqa: BLE001 - shown as a problem, never breaks the page
        return {"error": f"Could not read {path.name}: {e}"[:200], "path": str(path)}


def register(app, h) -> None:
    onprem = app.state.mode == "onprem"
    # A stored time (UTC; SQLite gives it back without a zone) in this server's own time zone.
    h.templates.env.filters["local_time"] = lambda d, fmt="%d %b %Y, %H:%M": _aware(d).astimezone().strftime(fmt) if d else "-"

    # ---- Settings --------------------------------------------------------------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, tab: str = "", msg: str = "", error: str = ""):
        s, r = org_session(h, request)
        if r:
            return r
        db, admin, _ = s
        boss = roles.can_manage(admin)
        tabs = ["general", "account", "data"] if boss else ["account"]
        tab = tab if tab in tabs else tabs[0]
        keep = [("Recordings", settings.keep_recordings_days), ("Transcripts", settings.keep_transcripts_days),
                ("Call summaries and events", settings.keep_events_days), ("PC performance samples", settings.keep_perf_days),
                ("PC log files", settings.keep_logs_days)]
        return h.page(request, "ui2_settings.html", {"_s": s, "tab": tab, "tabs": tabs, "org": db.get(Org, admin.org_id), "boss": boss, "keep": keep,
                                                     "cfg": settings, "role_names": roles.ROLE_NAMES, "msg": msg, "error": error})

    @app.post("/settings/agents")
    def settings_agents(request: Request, csrf: str = Form(""), grace_days: int = Form(3), message: str = Form("")):
        """Days a PC may stay offline and the message to every agent: the same rule as before (the owner only)."""
        s, r = org_session(h, request, csrf, manage=True)
        if r:
            return r
        db, admin, _ = s
        try:
            service.require_owner(admin)
            org = db.get(Org, admin.org_id)
            agent_api.set_agent_settings(org, grace_days, message)
            db.commit()
            h.audit(db, request, admin, "org_agent_settings", "org", org.id, org_id=org.id, grace_days=org.grace_days, message=org.agent_message)
            return h.go("/settings", "Saved. PCs get it at their next check-in.")
        except HTTPException as e:
            if e.status_code == 403:
                raise
            return h.go("/settings", error=str(e.detail))
        finally:
            db.close()

    # ---- Server ----------------------------------------------------------------------------------------------------
    @app.get("/server", response_class=HTMLResponse)
    def server_page(request: Request):
        s, r = org_session(h, request, manage=True)
        if r:
            return r
        db, admin, _ = s
        now = datetime.now(timezone.utc)
        oid = admin.org_id
        data_dir = Path(settings.data_dir).resolve()
        disk = None
        try:
            u = shutil.disk_usage(data_dir if data_dir.exists() else Path(data_dir.anchor or "."))
            disk = {"total": u.total, "used": u.used, "free": u.free, "pct": round(u.used * 100 / u.total) if u.total else 0}
        except OSError:
            pass
        files = {}
        for kind in ("recording", "log"):
            n, size = db.execute(select(func.count(), func.coalesce(func.sum(AgentFile.size), 0))
                                 .where(AgentFile.org_id == oid, AgentFile.kind == kind)).one()
            files[kind] = {"n": n or 0, "size": size or 0}
        # How fast the disk fills: what arrived in the last 30 days, if anything did.
        month = db.scalar(select(func.coalesce(func.sum(AgentFile.size), 0))
                          .where(AgentFile.org_id == oid, AgentFile.created_at >= now - timedelta(days=30))) or 0
        months_left = int(disk["free"] / month) if disk and month else None
        rels = db.scalars(select(Release).where(Release.org_id == oid)).all()
        rel_size = sum(x.size or 0 for x in rels)
        counts = {"transcripts": db.scalar(select(func.count()).select_from(Transcript).where(Transcript.org_id == oid)) or 0,
                  "events": db.scalar(select(func.count()).select_from(AgentEvent).where(AgentEvent.org_id == oid)) or 0}
        threads = {t.name for t in threading.enumerate() if t.is_alive()}
        log_file = data_dir.parent / "server.log"
        ln = db.get(CloudLink, 1) if onprem else None
        ctx = {"_s": s, "host": socket.gethostname(), "os": platform.platform(terse=True), "version": VERSION,
               "public_url": settings.public_url, "started": STARTED, "uptime": ago(now - STARTED), "data_dir": str(data_dir),
               "disk": disk, "files": files, "month": month, "months_left": months_left, "releases": {"n": len(rels), "size": rel_size},
               "counts": counts, "db": _database(db), "cleanup": "agent2-retention" in threads, "checkin": "cloud-checkin" in threads,
               "checkin_hours": settings.server_checkin_hours,
               "link": ln, "cert_left": (_aware(ln.cert_exp) - now).days if ln and ln.cert_exp else None,
               "tls": _certificate(data_dir.parent / "tls-cert.pem"), "log_file": str(log_file) if log_file.exists() else "",
               "log_size": log_file.stat().st_size if log_file.exists() else 0,
               "keep": [("Recordings", settings.keep_recordings_days, "LICSRV_KEEP_RECORDINGS_DAYS"),
                        ("Transcripts", settings.keep_transcripts_days, "LICSRV_KEEP_TRANSCRIPTS_DAYS"),
                        ("Call summaries and events", settings.keep_events_days, "LICSRV_KEEP_EVENTS_DAYS"),
                        ("PC performance samples", settings.keep_perf_days, "LICSRV_KEEP_PERF_DAYS"),
                        ("PC log files", settings.keep_logs_days, "LICSRV_KEEP_LOGS_DAYS")],
               "human": human}
        return h.page(request, "ui2_server.html", ctx)

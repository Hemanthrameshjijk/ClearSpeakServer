"""Background clean-up (once an hour): deletes data older than its retention (LICSRV_KEEP_*_DAYS), never a recording on
legal hold, plus finished listening sessions, old commands and seen request stamps."""

from __future__ import annotations

import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, or_, select

from ..config import settings
from . import wavmix
from .api import data_dir
from .models import AgentCommand, AgentEvent, AgentFile, AgentNonce, ListenSession, Transcript

PARTS_DAYS = 3  # a part folder without its recording row is deleted after this long


def sweep(db, now: datetime | None = None) -> dict:
    """One pass; returns how many rows of each kind went."""
    now = now or datetime.now(timezone.utc)
    ms = lambda days: int((now - timedelta(days=days)).timestamp() * 1000)  # noqa: E731
    out = {}
    out["events"] = db.execute(delete(AgentEvent).where(AgentEvent.type != "perf", AgentEvent.ts < ms(settings.keep_events_days))).rowcount
    out["perf"] = db.execute(delete(AgentEvent).where(AgentEvent.type == "perf", AgentEvent.ts < ms(settings.keep_perf_days))).rowcount
    files = 0
    for kind, days in (("log", settings.keep_logs_days), ("recording", settings.keep_recordings_days)):
        q = select(AgentFile).where(AgentFile.kind == kind, AgentFile.created_at < now - timedelta(days=days), AgentFile.legal_hold.is_(False))
        for f in db.scalars(q):
            if f.path:
                Path(f.path).unlink(missing_ok=True)
                wavmix.drop(f.path)
            shutil.rmtree(data_dir() / "parts" / f.id, ignore_errors=True)  # an upload that never finished
            db.delete(f)
            files += 1
    out["files"] = files
    out["parts"] = _orphan_parts(db, now)
    out["mixes"] = wavmix.sweep(data_dir() / "recordings", now.timestamp())
    out["joined"] = wavmix.sweep_joined(data_dir() / "cache" / "joined", now.timestamp())
    held = select(AgentFile.call_id).where(AgentFile.legal_hold.is_(True))
    out["transcripts"] = db.execute(delete(Transcript).where(Transcript.created_at < now - timedelta(days=settings.keep_transcripts_days),
                                                             Transcript.call_id.not_in(held))).rowcount
    out["listen"] = db.execute(delete(ListenSession).where(ListenSession.created_at < now - timedelta(days=1))).rowcount
    # Only commands that are done or expired: a sign-out never expires and must still reach a PC away for longer.
    out["commands"] = db.execute(delete(AgentCommand).where(
        AgentCommand.created_at < now - timedelta(days=30),
        or_(AgentCommand.done_at.is_not(None), AgentCommand.expires_at < now))).rowcount
    db.execute(delete(AgentNonce).where(AgentNonce.seen_at < now - timedelta(hours=1)))
    db.commit()
    return out


def _orphan_parts(db, now: datetime) -> int:
    """Part folders of recordings whose row is gone (the PC was reinstalled, the size cap or the rules dropped it), left
    for PARTS_DAYS: deleted. Returns how many."""
    root = data_dir() / "parts"
    if not root.is_dir():
        return 0
    old = (now - timedelta(days=PARTS_DAYS)).timestamp()
    dirs = {d.name: d for d in root.iterdir() if d.is_dir()}
    known = set(db.scalars(select(AgentFile.id).where(AgentFile.id.in_(list(dirs))))) if dirs else set()
    n = 0
    for name, d in dirs.items():
        try:
            stale = d.stat().st_mtime < old
        except OSError:
            continue
        if name not in known and stale:
            shutil.rmtree(d, ignore_errors=True)
            n += 1
    return n


def start(session_factory) -> threading.Thread:
    def run():
        while True:
            try:
                with session_factory() as db:
                    sweep(db)
            except Exception as e:  # noqa: BLE001 - keep cleaning next hour
                print(f"Clean-up failed: {e}", flush=True)
            time.sleep(3600)

    t = threading.Thread(target=run, name="agent2-retention", daemon=True)
    t.start()
    return t

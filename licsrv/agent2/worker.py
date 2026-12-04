"""Background clean-up (once an hour): deletes data older than its retention (LICSRV_KEEP_*_DAYS), never a recording on
legal hold, plus finished listening sessions, old commands and seen request stamps."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, select

from ..config import settings
from . import wavmix
from .api import data_dir
from .models import AgentCommand, AgentEvent, AgentFile, AgentNonce, ListenSession, Transcript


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
            db.delete(f)
            files += 1
    out["files"] = files
    out["mixes"] = wavmix.sweep(data_dir() / "recordings", now.timestamp())
    held = select(AgentFile.call_id).where(AgentFile.legal_hold.is_(True))
    out["transcripts"] = db.execute(delete(Transcript).where(Transcript.created_at < now - timedelta(days=settings.keep_transcripts_days),
                                                             Transcript.call_id.not_in(held))).rowcount
    out["listen"] = db.execute(delete(ListenSession).where(ListenSession.created_at < now - timedelta(days=1))).rowcount
    out["commands"] = db.execute(delete(AgentCommand).where(AgentCommand.created_at < now - timedelta(days=30))).rowcount
    db.execute(delete(AgentNonce).where(AgentNonce.seen_at < now - timedelta(hours=1)))
    db.commit()
    return out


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

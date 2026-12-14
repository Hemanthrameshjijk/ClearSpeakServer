"""Speech-to-text on the Admin Server itself, for calls whose transcript is missing or covers only part of the call.

The agent's PC transcribes calls live and sends the transcript, but some arrive empty or short: transcription was
off, the PC sent only one part of a call it recorded in several files, or the transcript was lost before the server
kept every part. The recording is here, so this server can transcribe it: each side on its own (agent on the left
channel, caller on the right), with faster-whisper (CTranslate2, CPU, int8) and its voice detector so silence is not
turned into words. Numbers are masked like the PC's transcripts.

Optional, like the form model: it runs only when the `faster_whisper` package is installed and a model folder
(a CTranslate2 Whisper model: model.bin, config.json, tokenizer.json, vocabulary.*) is at model_dir(). install.ps1
copies an `asr_model` folder there; `clearspeak_admin.py asr-model` downloads one.

Two ways in: an admin clicks "Transcribe on this server" on a call, and a background sweep transcribes recent calls
whose transcript is missing or covers less than half the recording (only for people whose policy sends transcripts
to this server). One call at a time, on half the CPU cores, so the server stays responsive."""

from __future__ import annotations

import importlib.util
import json
import queue
import math
import os
import threading
import time
import wave
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from ..config import settings

RATE = 16000
SYNC = False  # tests: run the job on the calling thread
SWEEP_EVERY_S = 300
SWEEP_DAYS = 3  # only recent calls: an old call nobody opens is not worth the CPU
MIN_AGE_S = 120  # let the PC's own transcript arrive first
RETRY_AFTER_S = 24 * 3600
COVER_MIN = 0.5  # a transcript ending before half the recording counts as partial

_lock = threading.Lock()  # one model, one call at a time
_start_lock = threading.Lock()
_checked: dict[str, tuple] = {}  # call key -> the complete recordings it had when the sweep found it needs nothing
_model: dict = {}
JOBS: dict[str, dict] = {}  # call key -> {"queued": unix s, "started": unix s or 0}; removed when done
_queue: "queue.Queue[tuple]" = queue.Queue()  # calls waiting: one worker transcribes them one after another
_worker: dict = {}
LAST: dict[str, str] = {}  # call key -> error of the last attempt (shown on the call page)


def model_dir() -> Path:
    return Path(os.environ.get("CLEARSPEAK_ASR_MODEL_DIR") or Path(settings.data_dir) / "asr_model")


def engine_installed() -> bool:
    return importlib.util.find_spec("faster_whisper") is not None


def available() -> bool:
    return engine_installed() and (model_dir() / "model.bin").is_file()


def why_not() -> str:
    """What is missing, in words for the admin ("" when it can run)."""
    if not engine_installed():
        return "the speech-to-text package is not installed (run install.ps1 again, it installs faster-whisper)"
    if not (model_dir() / "model.bin").is_file():
        return f"no speech-to-text model at {model_dir().resolve()} (copy the asr_model folder there)"
    return ""


# ---- audio -------------------------------------------------------------------------------------------------------------
def read_side(path: str, side: int):
    """One channel of a 16-bit WAV as float32 at 16 kHz (None when the file has no such channel or cannot be read).
    Read in blocks so a long call does not need the whole stereo file in memory twice."""
    import numpy as np

    with wave.open(str(path), "rb") as w:
        ch, width, rate, n = w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes()
        if width != 2 or side >= ch or n == 0:
            return None
        out = []
        while True:
            raw = w.readframes(RATE * 60)
            if not raw:
                break
            a = np.frombuffer(raw, dtype="<i2")[side::ch].astype(np.float32) / 32768.0
            out.append(a)
    x = np.concatenate(out) if out else np.zeros(0, dtype=np.float32)
    if rate != RATE and len(x):
        m = int(round(len(x) * RATE / rate))
        x = np.interp(np.linspace(0, len(x) - 1, m), np.arange(len(x)), x).astype(np.float32)
    return x


def channels(path: str) -> int:
    try:
        with wave.open(str(path), "rb") as w:
            return w.getnchannels()
    except (OSError, wave.Error, EOFError):
        return 0


# ---- model ------------------------------------------------------------------------------------------------------------
def _get_model():
    if "m" not in _model:
        from faster_whisper import WhisperModel

        threads = max(1, (os.cpu_count() or 2) // 2)
        _model["m"] = WhisperModel(str(model_dir()), device="cpu", compute_type="int8", cpu_threads=threads)
    return _model["m"]


def _segments_of(model, audio) -> list[dict]:
    """Whisper's segments of one side, as (start_ms, end_ms, text, conf); hallucinated lines on noise dropped."""
    segs, _ = model.transcribe(audio, language="en", beam_size=2, vad_filter=True, condition_on_previous_text=False,
                               vad_parameters={"min_silence_duration_ms": 500})
    out = []
    for s in segs:
        text = (s.text or "").strip()
        if not text or (s.no_speech_prob > 0.6 and s.avg_logprob < -1.0):
            continue
        out.append({"start_ms": int(s.start * 1000), "end_ms": int(s.end * 1000), "text": text,
                    "conf": round(math.exp(min(0.0, s.avg_logprob)), 3)})
    return out


def transcribe_file(path: str, model=None) -> list[dict]:
    """Both sides of one recording, each line with its speaker, sorted as said. A mono file is the agent's side. Not masked
    here: _store masks when the person's rules hide numbers."""
    model = model or _get_model()
    out = []
    sides = [(0, "agent"), (1, "caller")] if channels(path) >= 2 else [(0, "agent")]
    for side, who in sides:
        audio = read_side(path, side)
        if audio is None or not len(audio):
            continue
        for g in _segments_of(model, audio):
            out.append({"speaker": who, **g, "text": g["text"][:2000]})
    out.sort(key=lambda g: (g["start_ms"], g["end_ms"]))
    return out


def transcribe_call(recs: list, model=None) -> list[dict]:
    """The whole call from all its recording files: each file's lines moved to where the file starts in the call (by
    its start time, or right after the file before when that is unknown)."""
    recs = [r for r in recs if r.complete and r.path and r.fmt == "wav" and Path(r.path).is_file()]
    recs.sort(key=lambda r: (r.start_ms or 0, r.created_at or datetime.min.replace(tzinfo=timezone.utc)))
    base = min((r.start_ms for r in recs if r.start_ms), default=0)
    out, end = [], 0
    for k, r in enumerate(recs):
        off = (r.start_ms - base) if (r.start_ms and base) else end
        lines = transcribe_file(r.path, model)
        for g in lines:
            g["start_ms"] += off
            g["end_ms"] += off
            g["part"], g["src"], g["rid"] = k, "server", r.id
        out += lines
        end = max(end, off + (r.duration_s or 0) * 1000, max((g["end_ms"] for g in lines), default=0) + 1000)
    out.sort(key=lambda g: (g["start_ms"], g["end_ms"]))
    return out


# ---- what needs it -----------------------------------------------------------------------------------------------------
def coverage(segments: list | None, recs: list) -> float:
    """How much of the recorded call the transcript reaches (1.0 when there is nothing to compare)."""
    total = sum((r.duration_s or 0) for r in recs if r.complete)
    if total <= 0:
        return 1.0
    segs = [g for g in (segments or []) if isinstance(g, dict)]
    if not segs:
        return 0.0
    last = max(int(g.get("end_ms") or 0) for g in segs)
    return min(1.0, last / 1000 / total)


def needs_it(segments: list | None, recs: list) -> bool:
    done = [r for r in recs if r.complete and r.fmt == "wav"]
    if not done:
        return False
    segs = [g for g in (segments or []) if isinstance(g, dict)]
    if any(g.get("src") == "server" for g in segs):  # made here: again only when a file arrived after it
        covered = {g.get("rid") for g in segs}
        return any(r.id not in covered for r in done)
    return coverage(segs, recs) < COVER_MIN


# ---- jobs --------------------------------------------------------------------------------------------------------------
def _store(db, dev_org: str, dev_id: str, user_id: str, call_id: str, segs: list[dict], recs: list) -> bool:
    """Stores the server's transcript, unless the PC's own arrived while this one was made and now covers the call.
    False when it kept the PC's."""
    from sqlalchemy.exc import IntegrityError

    from ..models import Org
    from . import policy as pol
    from .api import mask
    from .models import Transcript

    org = db.get(Org, dev_org)
    if org is not None and pol.effective(db, org, user_id)[0]["settings"].get("transcript_mask", False):
        segs = [{**g, "text": mask(g["text"])} for g in segs]
    for _ in range(2):
        row = db.scalar(select(Transcript).where(Transcript.device_id == dev_id, Transcript.call_id == call_id))
        if row is not None and not needs_it(row.segments, recs):
            return False
        if row is None:
            row = Transcript(org_id=dev_org, device_id=dev_id, user_id=user_id, call_id=call_id)
            db.add(row)
        row.segments, row.text, row.lang = segs, " ".join(g["text"] for g in segs), "en"
        try:
            db.commit()
            return True
        except IntegrityError:  # the PC's transcript made the row meanwhile: look again
            db.rollback()
    return False


def _cache_file() -> Path:
    return Path(settings.data_dir) / "cache" / "asr_tried.json"


def _tried() -> dict:
    try:
        return json.loads(_cache_file().read_text())
    except (OSError, ValueError):
        return {}


def _mark_tried(key: str) -> None:
    d = {k: v for k, v in _tried().items() if v > time.time() - 7 * 86400}
    d[key] = time.time()
    try:
        _cache_file().parent.mkdir(parents=True, exist_ok=True)
        _cache_file().write_text(json.dumps(d))
    except OSError:
        pass


def run_job(key: str, org_id: str, dev_id: str, user_id: str, call_id: str, session_factory) -> None:
    """Transcribe one call's recordings and store the transcript (replacing a missing or partial one)."""
    from .models import AgentFile

    try:
        with _lock:
            with session_factory() as db:
                recs = list(db.scalars(select(AgentFile).where(AgentFile.device_id == dev_id, AgentFile.kind == "recording",
                                                              AgentFile.call_id == call_id)))
                db.expunge_all()
            segs = transcribe_call(recs)
            with session_factory() as db:
                _store(db, org_id, dev_id, user_id, call_id, segs, recs)
        LAST.pop(key, None)
    except Exception as e:  # noqa: BLE001 - a bad file or a broken model must not stop the server
        LAST[key] = f"{type(e).__name__}: {e}"[:300]
        print(f"Server transcription of {key} failed: {LAST[key]}", flush=True)
    finally:
        _mark_tried(key)
        JOBS.pop(key, None)


def start_job(key: str, org_id: str, dev_id: str, user_id: str, call_id: str, session_factory) -> bool:
    """Puts the call in the queue; False when it is already waiting or being transcribed."""
    with _start_lock:
        if key in JOBS:
            return False
        JOBS[key] = {"queued": time.time(), "started": 0}
        if not SYNC and "t" not in _worker:
            _worker["t"] = threading.Thread(target=_work, name="asr-worker", daemon=True)
            _worker["t"].start()
    if SYNC:
        JOBS[key]["started"] = time.time()
        run_job(key, org_id, dev_id, user_id, call_id, session_factory)
    else:
        _queue.put((key, org_id, dev_id, user_id, call_id, session_factory))
    return True


def _work() -> None:
    while True:
        job = _queue.get()
        if job[0] in JOBS:
            JOBS[job[0]]["started"] = time.time()
        run_job(*job)


def waiting_before(key: str) -> int:
    """How many calls are ahead of this one in the queue (0 when it is being transcribed)."""
    j = JOBS.get(key)
    if not j or j.get("started"):
        return 0
    return sum(1 for o in list(JOBS.values()) if o.get("queued", 0) < j["queued"])


def due(db, now: datetime | None = None) -> list[tuple]:
    """Recent calls to transcribe here: (key, org, device, user, call id), oldest first."""
    from . import policy as pol
    from ..models import Org
    from .models import AgentFile, Transcript

    now = now or datetime.now(timezone.utc)
    tried = _tried()
    rows = db.scalars(select(AgentFile).where(AgentFile.kind == "recording", AgentFile.complete.is_(True),
                                              AgentFile.call_id != "", AgentFile.created_at >= now - timedelta(days=SWEEP_DAYS))
                      .order_by(AgentFile.created_at)).all()
    calls: dict[tuple, list] = {}
    for r in rows:
        calls.setdefault((r.org_id, r.device_id, r.user_id, r.call_id), []).append(r)
    young = time.time() - MIN_AGE_S
    out, policies = [], {}
    for (org_id, dev_id, user_id, cid), recs in calls.items():
        key = f"c.{dev_id}.{cid}"
        files = tuple(sorted(r.id for r in recs))
        if key in JOBS or tried.get(key, 0) > time.time() - RETRY_AFTER_S or _checked.get(key) == files:
            continue
        if any(_finished_at(r) > young for r in recs):  # the upload finished just now: the PC's transcript follows
            continue
        if (org_id, user_id) not in policies:
            org = db.get(Org, org_id)
            policies[(org_id, user_id)] = bool(org and pol.effective(db, org, user_id)[0].get("settings", {}).get("transcript_upload", False))
        if not policies[(org_id, user_id)]:
            continue
        t = db.scalar(select(Transcript).where(Transcript.device_id == dev_id, Transcript.call_id == cid))
        if needs_it(t.segments if t else None, recs):
            out.append((key, org_id, dev_id, user_id, cid))
        else:
            _checked[key] = files  # looked at again only when another file of the call arrives
    if len(_checked) > 50_000:
        _checked.clear()
    return out


def _finished_at(r) -> float:
    """When a recording's upload finished: its file's time (the row's created_at is when its first part came)."""
    try:
        return Path(r.path).stat().st_mtime
    except (OSError, TypeError):
        return 0.0


def sweep_once(session_factory) -> int:
    if not available():
        return 0
    with session_factory() as db:
        todo = due(db)
    for job in todo[:50]:  # the queue takes them one after another; the next sweep adds more
        start_job(*job, session_factory)
    return len(todo)


def start_sweeper(session_factory) -> threading.Thread:
    def run():
        time.sleep(60)
        while True:
            try:
                sweep_once(session_factory)
            except Exception as e:  # noqa: BLE001 - try again next round
                print(f"Server transcription sweep failed: {e}", flush=True)
            time.sleep(SWEEP_EVERY_S)

    t = threading.Thread(target=run, name="asr-sweep", daemon=True)
    t.start()
    return t

"""Agent API v2, the app's side (docs/agent-api-v2.md): enrol, policy, events, logs, heartbeat and commands, recordings,
transcripts, live listen and updates."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import agent_api, security, tokens
from ..config import settings
from ..db import get_db
from ..onprem.link import NotActivated
from ..models import AdminUser, AuditLog, Device, License, Org, User
from . import policy as pol
from . import problems
from .auth import verify
from .models import (AgentCommand, AgentEvent, AgentFile, AgentLive, EnrollToken, ListenSession, Release, Team, Transcript, UpdatePin,
                     UserTeam, WindowsLogin)

TOKEN_PREFIX = "CSE1-"
EVENT_TYPES = {"call.summary", "call.quality", "call.form", "preshift", "exposure", "perf", "error", "status", "inventory"}
MAX_EVENTS = 200
PART_BYTES = 8 * 1024 * 1024
LOG_BYTES = 20 * 1024 * 1024
ONLINE_SECONDS = 90  # several missed heartbeats (every HEARTBEAT_S) before a PC shows offline
COMMANDS = ("message", "refresh_policy", "collect_logs", "sign_out", "listen.start", "listen.stop", "fill_form")
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def heartbeat_seconds() -> int:
    """How often the app should send its heartbeat (the reply's `next_s`): env LICSRV_HEARTBEAT_S, default 10, 5..300."""
    try:
        n = int(os.environ.get("LICSRV_HEARTBEAT_S", "10").strip())
    except ValueError:
        n = 10
    return max(5, min(300, n))


def online_seconds() -> int:
    """How long after its last heartbeat a PC still counts as online: ONLINE_SECONDS, or three heartbeats when the
    heartbeat is set slower (LICSRV_HEARTBEAT_S=120 showed every PC offline for 30 s of each cycle)."""
    return max(ONLINE_SECONDS, 3 * heartbeat_seconds())


def hash_token(token: str) -> str:
    return hashlib.sha256(f"clearspeak-enroll-v1|{token.strip()}".encode()).hexdigest()


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(24)


def data_dir() -> Path:
    d = Path(settings.data_dir)
    d.mkdir(parents=True, exist_ok=True)
    return d


def safe(text: str, n: int = 80) -> str:
    return _SAFE.sub("_", text)[:n].strip("._") or "x"


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def version_tuple(v: str) -> tuple:
    """A version for comparing: four numbers ("1.4.0" and the MSI's "1.4.0.0" are the same), then a pre-release below
    its final release ("1.5.0-rc1" < "1.5.0"). Build data after "+" is ignored. Before, tuples of different length and
    pre-releases compared as newer, and the PCs installed the same build over and over."""
    text = (v or "").strip().lstrip("vV").split("+", 1)[0]
    main, _, pre = text.partition("-")
    nums = [int(x) if x.isdigit() else 0 for x in main.split(".")[:4]]
    nums += [0] * (4 - len(nums))
    return (*nums, 0 if pre else 1, pre)


# ---- masking (when Policies > Recording hides numbers: the PC masks first; this is the second pass) --------------------------------------------------------
_MASKS = [
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),  # emails
    re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),  # card numbers, 12-digit ids, long numbers
    # Phone numbers: 10 or more digits, at most two separators between groups (as the app counts them). Counting
    # characters masked dates ("2026-12-15") and short lists of numbers.
    re.compile(r"(?<!\d)\+?\(?\d(?:[ .()-]{0,2}\d){9,}(?!\d)"),
]


def mask(text: str) -> str:
    for r in _MASKS:
        text = r.sub("[masked]", text)
    return text


# ---- live listen buffers (memory only: nothing is written to disk) -------------------------------------------------
# No browser has fetched a session's sound for this long: nobody is listening, the PC stops sending. The page asks
# several times a second; the margin covers a browser that slows timers in a tab in the background (up to once a minute).
LISTEN_IDLE_S = 90


class ListenBuffers:
    def __init__(self):
        self._lock = threading.Lock()
        self._chunks: dict[str, deque] = {}
        self._touched: dict[str, float] = {}
        self._ended: dict[str, str] = {}  # why the PC stopped sending (from ClearSpeak 0.3.4)
        self._fetched: dict[str, float] = {}  # when the listening page last asked for sound

    def push(self, session: str, seq: int, data: bytes) -> None:
        with self._lock:
            now = time.time()
            q = self._chunks.setdefault(session, deque(maxlen=40))
            q.append((seq, data))
            self._touched[session] = now
            self._fetched.setdefault(session, now)  # the wait for a listener starts with the first sound
            self._forget_old(now)

    def abandoned(self, session: str, now: float | None = None) -> bool:
        """The listening page stopped asking for sound (closed without pressing Stop)."""
        with self._lock:
            t = self._fetched.get(session)
        return t is not None and (now or time.time()) - t > LISTEN_IDLE_S

    def abandon(self, session: str, why: str) -> None:
        """Nobody listens any more: the sound kept so far goes, the reason stays for a page that comes back."""
        with self._lock:
            self._chunks.pop(session, None)
            self._fetched.pop(session, None)
            self._ended[session] = why
            self._touched[session] = time.time()

    def end(self, session: str, why: str) -> None:
        with self._lock:
            self._ended[session] = why
            self._touched[session] = time.time()

    def ended(self, session: str) -> str:
        with self._lock:
            return self._ended.get(session, "")

    def after(self, session: str, seq: int) -> tuple[int, bytes]:
        with self._lock:
            self._fetched[session] = self._touched[session] = time.time()
            q = self._chunks.get(session) or ()
            got = [(s, d) for s, d in q if s > seq]
        if not got:
            return seq, b""
        return got[-1][0], b"".join(d for _, d in got)

    def drop(self, session: str) -> None:
        with self._lock:
            self._chunks.pop(session, None)
            self._touched.pop(session, None)
            self._ended.pop(session, None)
            self._fetched.pop(session, None)
            self._forget_old(time.time())

    def _forget_old(self, now: float) -> None:
        """Sessions nobody stopped (the browser was closed): forgotten after an hour. Called with the lock held."""
        old = now - 3600
        for k in [k for k, t in self._touched.items() if t < old]:
            self._chunks.pop(k, None)
            self._touched.pop(k, None)
            self._ended.pop(k, None)
            self._fetched.pop(k, None)


LISTEN = ListenBuffers()


class EnrolIn(BaseModel):
    enroll_token: str = Field(max_length=100)
    device_code: str = Field(max_length=80)
    device_pubkey: str = Field(max_length=64)
    app_version: str = Field(default="", max_length=40)
    hostname: str = Field(default="", max_length=200)
    windows_user: str = Field(default="", max_length=200)
    user_name: str = Field(default="", max_length=200)
    user_email: str = Field(default="", max_length=320)
    # The person the installer's user picked by name (POST /v2/agent/enrol/person). Empty = found by Windows login.
    person_name: str = Field(default="", max_length=1000)


class TokenIn(BaseModel):
    enroll_token: str = Field(max_length=100)


class PersonIn(BaseModel):
    enroll_token: str = Field(max_length=100)
    name: str = Field(default="", max_length=1000)


def person_name(text: str) -> str:
    """A person's name as typed: trimmed, inner spaces collapsed."""
    return " ".join(text.split())


def check_person_name(text: str) -> str:
    name = person_name(text)
    if not name:
        raise HTTPException(422, "Enter your name.")
    if len(name) > 200:
        raise HTTPException(422, "Enter a name of at most 200 characters.")
    return name


def people_named(db: Session, org_id: str, name: str) -> list[User]:
    """Everyone in the organisation with this name, ignoring case and extra spaces."""
    key = person_name(name).casefold()
    return [u for u in db.scalars(select(User).where(User.org_id == org_id).order_by(User.created_at)) if person_name(u.name).casefold() == key]


USED_UP = "This installer has been used on as many PCs as allowed. Ask your admin."


def valid_token(db: Session, request: Request, text: str, check_uses: bool = False) -> EnrollToken:
    """The enrol token, if it may be used now. A wrong one counts against the network's address, as a wrong sign-in does."""
    ip = security.client_ip(request)
    if security.ip_blocked(ip):
        raise HTTPException(429, "Too many wrong attempts from this network. Try again later.")
    tok = db.scalar(select(EnrollToken).where(EnrollToken.token_hash == hash_token(text)))
    now = datetime.now(timezone.utc)
    if not tok or tok.revoked or (tok.expires_at and _aware(tok.expires_at) <= now):
        security.ip_failed(ip)
        raise HTTPException(400, "This installer's enrol token is not valid any more. Ask your admin for a new installer.")
    if check_uses and tok.max_uses and tok.uses >= tok.max_uses:
        raise HTTPException(409, USED_UP)
    return tok


def _int(v, default: int) -> int:
    """A whole number that fits the database's 64-bit column, else `default`."""
    try:
        n = int(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return n if -(2 ** 62) < n < 2 ** 62 else default


def _log(db, request, org_id, action, target_id="", **detail):
    db.add(AuditLog(admin_id=None, org_id=org_id, action=action, target_type="device", target_id=target_id, detail=detail,
                    ip=security.client_ip(request)))


def device_user_org(db: Session, dev: Device) -> tuple[User, Org]:
    return db.get(User, dev.user_id), db.get(Org, dev.org_id)


REENROL_REASON = "enrolled again on the same PC"
# ClearSpeak was removed from the PC (its uninstaller told the server): the seat is free, the person and every call,
# report and log stay, and installing again with the installer's token brings them back.
UNINSTALL_REASON = "ClearSpeak was uninstalled from the PC"
UPDATE_PREFIX = "CLNUPD1."


def mark_uninstalled(db: Session, dev: Device, when: datetime) -> None:
    """ClearSpeak is gone from this PC: its license ends (the seat is free), the device key stops working, unsent
    commands are closed, and the person moves to Deactivated on the Agents page. Calls, reports and logs stay."""
    for lic in db.scalars(select(License).where(License.user_id == dev.user_id, License.device_code == dev.device_code,
                                                License.status == "active")):
        lic.status, lic.revoked_reason = "revoked", UNINSTALL_REASON
    dev.status = "uninstalled"
    close_problem(db, dev, when)
    for c in db.scalars(select(AgentCommand).where(AgentCommand.device_id == dev.id, AgentCommand.done_at.is_(None))):
        c.done_at, c.ok, c.detail = when, False, "ClearSpeak was uninstalled from the PC"
    server_event(db, dev, "app.uninstalled", when, {"app_version": dev.app_version or ""})


def server_event(db: Session, dev: Device, etype: str, when: datetime, body: dict, after_ms: int = 0) -> None:
    """An event the server makes from what it sees (not sent by the PC; a PC cannot send these types, see EVENT_TYPES)."""
    db.add(AgentEvent(id=f"srv-{secrets.token_hex(12)}", org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, seq=0, type=etype,
                      ts=int(when.timestamp() * 1000) + after_ms, body=body))


def merge_transcript(old: list, new: list, t0: int, rec_starts: list[int]) -> list:
    """A call's transcript with one more part. ClearSpeak 0.3.7 can record a call in several files and sends one
    transcript per file, each timed from the start of its own file, all with the call's id; the server kept only the
    last one (11 Dec: a 37 min call showed the 2 min transcript of its second file). Each part keeps its own times
    ("rs"/"re"), a fingerprint ("ph", so the same part sent again changes nothing) and its file's start ("t0": from
    the PC, or else the n-th recording of the call); the parts are laid out on the call's time line by those starts
    (one after the other when a start is unknown), and the lines sorted as they were said. Pure."""
    ph = hashlib.sha256(json.dumps([[g["speaker"], g["start_ms"], g["text"]] for g in new]).encode()).hexdigest()[:16]
    old = [g for g in old if isinstance(g, dict)]
    if any(g.get("ph") == ph for g in old):
        return old
    if old and not any("ph" in g for g in old):  # stored before parts were kept: it is part 0 as it is
        old = [{**g, "part": 0, "ph": "", "rs": g.get("start_ms", 0), "re": g.get("end_ms", 0), "t0": 0} for g in old]
    k = 1 + max((g.get("part", 0) for g in old), default=-1)
    if not t0 and k < len(rec_starts):
        t0 = rec_starts[k]
    segs = old + [{**g, "part": k, "ph": ph, "rs": g["start_ms"], "re": g["end_ms"], "t0": t0} for g in new]
    parts: dict[int, list] = {}
    for g in segs:
        parts.setdefault(g.get("part", 0), []).append(g)
    if 0 in parts and not parts[0][0].get("t0") and rec_starts:
        for g in parts[0]:
            g["t0"] = rec_starts[0]
    starts = [p[0]["t0"] for p in parts.values() if p[0].get("t0")]
    base = min(starts) if starts else 0
    end = 0
    for n in sorted(parts, key=lambda n: (parts[n][0].get("t0") or float("inf"), n)):
        p = parts[n]
        off = p[0]["t0"] - base if p[0].get("t0") and base else end
        for g in p:
            g["start_ms"], g["end_ms"] = g["rs"] + off, g["re"] + off
        end = max(end, max(g["end_ms"] for g in p) + 1000)
    segs.sort(key=lambda g: (g["start_ms"], g["end_ms"]))
    return segs


def problem_of(state: dict | None) -> tuple[str, str] | None:
    """The problem a heartbeat reports, as (state, text), or None while the PC is fine."""
    st = state if isinstance(state, dict) else {}
    if st.get("state") not in ("error", "attention"):
        return None
    return str(st["state"]), str(st.get("problem") or "")[:600]


def _same_problem(a: tuple[str, str], b: tuple[str, str]) -> bool:
    """The same kind of problem, though its text changed a little (e.g. "saving CPU (step 1)" -> "(step 2)")."""
    ta, tb = problems.status(a[1], a[0])["title"], problems.status(b[1], b[0])["title"]
    return a[0] == b[0] and ta == tb and ta not in ("PC error", "Needs attention")


def record_problem_change(db: Session, dev: Device, was: tuple[str, str] | None, now_p: tuple[str, str] | None, now: datetime) -> None:
    """Keep a history of what a PC reported in its heartbeat: "status.problem" when a problem starts (or changes) and
    "status.cleared" when it goes away, so a person's report shows past problems with when they started and were fixed.
    Made here (server clock); a PC cannot send these types itself (see EVENT_TYPES)."""
    if _alike(was, now_p):
        return
    if was is not None:
        server_event(db, dev, "status.cleared", now, {"state": was[0], "problem": was[1]})
    if now_p is not None:
        server_event(db, dev, "status.problem", now, {"state": now_p[0], "problem": now_p[1]}, 1 if was is not None else 0)
    _RECORDED[dev.id] = now_p


# A change in what the heartbeat reports is written to the history only once it has lasted this long (and is dated
# from when it was first seen): a PC flips between "ok" and "attention" for a beat or two during calls, which wrote
# hundreds of 10-second "problems" a day.
PROBLEM_SETTLE_S = 30
_RECORDED: dict[str, tuple[str, str] | None] = {}  # device -> the problem open in its history (None = fine)
_PENDING: dict[str, tuple[tuple[str, str] | None, datetime]] = {}  # device -> (a different state, when first seen)


def _alike(a: tuple[str, str] | None, b: tuple[str, str] | None) -> bool:
    return a == b or bool(a and b and _same_problem(a, b))


def recorded_problem(db: Session, dev_id: str) -> tuple[str, str] | None:
    """The problem open in this PC's history (its last status.problem not yet cleared), or None."""
    if dev_id not in _RECORDED:
        last = db.execute(select(AgentEvent.type, AgentEvent.body).where(
            AgentEvent.device_id == dev_id, AgentEvent.type.in_(("status.problem", "status.cleared")))
            .order_by(AgentEvent.ts.desc()).limit(1)).first()
        b = last.body if last and isinstance(last.body, dict) else {}
        _RECORDED[dev_id] = (str(b.get("state") or ""), str(b.get("problem") or "")) if last and last.type == "status.problem" else None
    return _RECORDED[dev_id]


def close_problem(db: Session, dev: Device, when: datetime) -> None:
    """The PC will not report again (revoked, enrolled again, or it went quiet): its open problem ends at `when`."""
    was = recorded_problem(db, dev.id)
    _PENDING.pop(dev.id, None)
    if was is not None:
        record_problem_change(db, dev, was, None, when)


def track_problem(db: Session, dev: Device, now_p: tuple[str, str] | None, now: datetime, last_beat: datetime | None) -> None:
    """Called with each heartbeat: writes a change to the history once it has lasted PROBLEM_SETTLE_S."""
    if last_beat is not None and now - last_beat > timedelta(seconds=online_seconds()):
        close_problem(db, dev, last_beat)  # it was offline: what it reported before ended when it went quiet
    was = recorded_problem(db, dev.id)
    if _alike(was, now_p):
        _PENDING.pop(dev.id, None)
        return
    pend = _PENDING.get(dev.id)
    if pend is None or not _alike(pend[0], now_p):
        pend = _PENDING[dev.id] = (now_p, now)
    if now - pend[1] >= timedelta(seconds=PROBLEM_SETTLE_S):
        _PENDING.pop(dev.id, None)
        record_problem_change(db, dev, was, now_p, pend[1])


def release_kind(r: Release) -> str:
    return "msi" if (r.filename or "").lower().endswith(".msi") else "exe"


def release_for(db: Session, dev: Device, ring: str, current: str) -> Release | None:
    """The version this PC should run, when it is not the one it has: the admin's pin for this PC (any version, also
    an older one), nothing while held, else the newest of its ring that is newer than what it has."""
    pin = db.get(UpdatePin, dev.id)
    if pin and pin.mode == "hold":
        return None
    if pin and pin.mode == "pin":
        r = db.scalar(select(Release).where(Release.org_id == dev.org_id, Release.version == pin.version))
        return r if r and version_tuple(r.version) != version_tuple(current) and release_file_ok(r) else None
    rings = {"pilot": ("pilot", "everyone"), "everyone": ("everyone",)}.get(ring, ())
    mine, best = version_tuple(current), None
    for r in db.scalars(select(Release).where(Release.org_id == dev.org_id, Release.ring.in_(rings))) if rings else ():
        if version_tuple(r.version) > mine and (best is None or version_tuple(r.version) > version_tuple(best.version)) and release_file_ok(r):
            best = r
    return best


def release_file_ok(r: Release) -> bool:
    """The release's file is still on disk. One deleted or moved was offered on every heartbeat, the download got 404,
    and the PCs piled up update.failed events."""
    return bool(r.path) and Path(r.path).is_file()


def sign_release(signer, dev: Device, r: Release) -> str:
    """What the PC's updater (running as SYSTEM) checks before it installs anything: this organisation's key says this
    exact file (sha256, size) is version X for this PC. A user who drops another file next to it gets nothing installed."""
    doc = {"v": 1, "org": dev.org_id, "dev": dev.id, "version": r.version, "sha256": r.sha256, "size": r.size,
           "kind": release_kind(r), "iat": int(time.time())}
    body = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
    return f"{UPDATE_PREFIX}{tokens.b64e(body)}.{tokens.b64e(signer.sign(body))}"


def access_off(db: Session, dev: Device, user: User | None, org: Org | None) -> str:
    """Why this PC may no longer use ClearSpeak, in words for the agent; "" while it may. Sent with every heartbeat,
    so switching off a person, a license or the organisation reaches the PC within a minute (revoking the PC itself
    already makes every request answer 401)."""
    if org is None or org.status != "active":
        return "Your organisation's ClearSpeak is suspended. Ask your admin."
    if user is None or not user.active:
        return "Your admin switched off your ClearSpeak access."
    active = db.scalar(select(License.id).where(License.user_id == user.id, License.device_code == dev.device_code,
                                                License.status == "active").limit(1))
    if active is None:
        return "Your admin revoked the license for this PC."
    return ""


def admin_blocked(db: Session, user: User, device_code: str) -> bool:
    """The admin switched this person's license for this PC off (not a reinstall's own clean-up): enrolling again from
    the same installer must not quietly bring the PC back. A new activation code from the admin still does."""
    last = db.scalar(select(License).where(License.user_id == user.id, License.device_code == device_code)
                     .order_by(License.issued_at.desc()).limit(1))
    return bool(last and last.status == "revoked" and last.revoked_reason not in (REENROL_REASON, UNINSTALL_REASON))


class ForAgents:
    """A signer for what keeps agents running but is no licence (rules, update manifests): an Admin Server signs these
    also in the grace days after its certificate ended (onprem.link.CERT_GRACE_DAYS); other signers as they are."""

    def __init__(self, signer):
        self._s = signer

    def sign(self, data: bytes) -> bytes:
        f = getattr(self._s, "sign_for_agents", None)
        return f(data) if callable(f) else self._s.sign(data)


def policy_for(db: Session, signer, dev: Device) -> tuple[str, int]:
    user, org = device_user_org(db, dev)
    data, ver = pol.effective(db, org, user.id)
    return pol.sign(ForAgents(signer), org.id, user.id, dev.id, data, ver), ver


def find_or_make_user(db: Session, org_id: str, body: EnrolIn, team_id: str | None) -> User:
    win = body.windows_user.strip().lower()
    email = body.user_email.strip().lower()
    user = None
    chosen = person_name(body.person_name)
    if chosen:
        # The name typed in the installer decides the person; the Windows login is only linked to them below.
        chosen = check_person_name(chosen)
        same = people_named(db, org_id, chosen)
        if len(same) > 1:
            raise HTTPException(409, f"Several people are called {chosen}. Ask your admin which one is you, or add your surname.")
        user = same[0] if same else None
        if user is None:
            user = User(org_id=org_id, name=chosen, email=email)
            db.add(user)
            db.flush()
    if user is None and win:
        link = db.get(WindowsLogin, (org_id, win))
        user = db.get(User, link.user_id) if link else None
    if user is None and email:
        user = db.scalar(select(User).where(User.org_id == org_id, User.email == email))
    if user is None:
        name = body.user_name.strip() or (win.split("\\")[-1] if win else "") or body.hostname.strip() or "New agent"
        user = User(org_id=org_id, name=name[:200], email=email)
        db.add(user)
        db.flush()
    if win and not db.get(WindowsLogin, (org_id, win)):
        db.add(WindowsLogin(org_id=org_id, windows_user=win, user_id=user.id))
    if team_id and not db.get(UserTeam, user.id):
        db.add(UserTeam(user_id=user.id, team_id=team_id))
        db.flush()
        pol.touch(db, org_id, [user.id])  # the person's other PCs now get the team's rules too
    return user


def register(app: FastAPI, issue) -> None:
    """`issue` is main's _issue(db, request, admin, user, device_code, features, days, replacing=None) -> License."""

    def signer():
        return app.state.keys

    # ---- 1. enrolment -----------------------------------------------------------------------------------------
    @app.post("/v2/agent/enrol/check")
    def enrol_check(body: TokenIn, request: Request, db: Session = Depends(get_db)):
        """The installer's first screen: is this the right server, and may this token enrol a PC now? Changes nothing."""
        tok = valid_token(db, request, body.enroll_token, check_uses=True)
        org = db.get(Org, tok.org_id)
        team = db.get(Team, tok.team_id) if tok.team_id else None
        return {"ok": True, "org": org.name if org else "", "team": team.name if team else ""}

    @app.post("/v2/agent/enrol/person")
    def enrol_person(body: PersonIn, request: Request, db: Session = Depends(get_db)):
        """The installer's second screen: is the typed name someone already here, someone new, or several people?
        Says nothing else about anyone (no list of names). Changes nothing."""
        tok = valid_token(db, request, body.enroll_token, check_uses=True)
        name = check_person_name(body.name)
        same = people_named(db, tok.org_id, name)
        if len(same) > 1:
            return {"status": "ambiguous", "name": name}
        if same:
            return {"status": "existing", "name": same[0].name, "active": bool(same[0].active)}
        return {"status": "new", "name": name}

    @app.post("/v2/agent/enrol")
    def enrol(body: EnrolIn, request: Request, db: Session = Depends(get_db)):
        ip = security.client_ip(request)
        tok = valid_token(db, request, body.enroll_token)
        now = datetime.now(timezone.utc)
        try:
            pub = tokens.b64d(body.device_pubkey)
            Ed25519PublicKey.from_public_bytes(pub)
        except ValueError:
            raise HTTPException(422, "Bad device key.") from None
        q = update(EnrollToken).where(EnrollToken.id == tok.id)
        if tok.max_uses:
            q = q.where(EnrollToken.uses < tok.max_uses)
        if db.execute(q.values(uses=EnrollToken.uses + 1)).rowcount != 1:
            raise HTTPException(409, USED_UP)
        user = find_or_make_user(db, tok.org_id, body, tok.team_id)
        admin = db.get(AdminUser, tok.created_by)
        # A reinstall on the same PC: the person's old license for this PC is replaced, so it does not take a second seat.
        try:
            devs = tokens.parse_device_code(body.device_code)
        except tokens.DeviceCodeError as e:
            raise HTTPException(422, str(e)) from None
        grouped = "-".join("".join(devs)[i:i + 4] for i in range(0, len("".join(devs)), 4))
        if not user.active:
            raise HTTPException(403, "Your admin switched off your ClearSpeak access.")
        if admin_blocked(db, user, grouped):
            raise HTTPException(403, "Your admin switched ClearSpeak off on this PC. Ask your admin for an activation code.")
        for old in db.scalars(select(License).where(License.user_id == user.id, License.status == "active", License.device_code == grouped)):
            old.status, old.revoked_reason = "revoked", REENROL_REASON
        for d in db.scalars(select(Device).where(Device.user_id == user.id, Device.device_code == grouped, Device.status == "active")):
            d.status = "revoked"
            close_problem(db, d, now)  # the old device id never sends another heartbeat
        db.flush()
        lic = issue(db, request, admin, user, body.device_code, tok.features, tok.days)
        org = db.get(Org, lic.org_id)
        lic.online = True
        lic.token = agent_api.short_token(lic, user, org, signer())
        dev = Device(org_id=lic.org_id, user_id=user.id, license_id=lic.id, device_code=lic.device_code, pubkey=tokens.b64e(pub),
                     app_version=body.app_version.strip(), last_seen_at=now, last_ip=ip, last_ts=0)
        db.add(dev)
        db.flush()
        data, ver = pol.effective(db, org, user.id)
        policy = pol.sign(signer(), org.id, user.id, dev.id, data, ver)
        _log(db, request, org.id, "agent_enrol", dev.id, enroll_token=tok.name, user_id=user.id, hostname=body.hostname[:100])
        db.commit()
        return {"device_id": dev.id, "license_id": lic.id, "token": lic.token, "server_time": int(now.timestamp()),
                "checkin_hours": settings.agent_checkin_hours, "license_end": _aware(lic.expires_at).isoformat(), "policy": policy}

    # ---- 2. policy -----------------------------------------------------------------------------------------------
    @app.post("/v2/agent/policy")
    async def get_policy(request: Request, db: Session = Depends(get_db)):
        dev, _ = await verify(request, db, 4096)
        text, ver = policy_for(db, signer(), dev)
        db.commit()
        return {"policy": text, "ver": ver}

    # ---- 3. events -----------------------------------------------------------------------------------------------
    @app.post("/v2/agent/events")
    async def events(request: Request, db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, 1024 * 1024)
        try:
            items = json.loads(raw).get("events")
            if not isinstance(items, list) or len(items) > MAX_EVENTS:
                raise ValueError
        except (ValueError, AttributeError):
            raise HTTPException(422, f"Send {{\"events\": [...]}} with at most {MAX_EVENTS} events.") from None
        ids = [str(e.get("id", ""))[:64] for e in items if isinstance(e, dict)]
        have = set(db.scalars(select(AgentEvent.id).where(AgentEvent.id.in_([i for i in ids if i])))) if ids else set()
        acked = []
        for e in items:
            if not isinstance(e, dict):
                continue
            eid, etype = str(e.get("id", ""))[:64], str(e.get("type", ""))[:40]
            if not eid:
                continue
            if eid not in have:
                # A bad time or number is kept with the server's time (and acked): skipped without an ack, the PC
                # sent it again in every batch for ever, taking one of its 200 places.
                ts, seq = _int(e.get("ts", 0), int(time.time() * 1000)), _int(e.get("seq", 0), 0)
                body = e.get("body") if isinstance(e.get("body"), dict) else {}
                db.add(AgentEvent(id=eid, org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, seq=seq,
                                  type=etype if etype in EVENT_TYPES else "other." + safe(etype, 30), ts=ts, body=body))
                have.add(eid)
            acked.append(eid)
        db.commit()
        return {"acked": acked}

    # ---- 4. logs -------------------------------------------------------------------------------------------------
    @app.post("/v2/agent/logs")
    async def logs(request: Request, name: str, day: str, db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, LOG_BYTES)
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
            raise HTTPException(422, "day must be YYYY-MM-DD.")
        fname = safe(name, 120)
        folder = data_dir() / "logs" / safe(dev.org_id) / safe(dev.id)
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{day}_{fname}.gz"
        path.write_bytes(raw)
        row = db.scalar(select(AgentFile).where(AgentFile.device_id == dev.id, AgentFile.kind == "log", AgentFile.name == fname, AgentFile.day == day))
        if row is None:
            row = AgentFile(org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, kind="log", name=fname, day=day)
            db.add(row)
        row.path, row.size, row.sha256, row.complete, row.fmt = str(path), len(raw), hashlib.sha256(raw).hexdigest(), True, "gz"
        row.created_at = datetime.now(timezone.utc)
        db.commit()
        return {"stored": True}

    # ---- 5. heartbeat and commands ---------------------------------------------------------------------------------
    @app.post("/v2/agent/heartbeat")
    async def heartbeat(request: Request, db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, 16384)
        try:
            state = json.loads(raw or b"{}")
            if not isinstance(state, dict):
                raise ValueError
        except ValueError:
            raise HTTPException(422, "Bad heartbeat.") from None
        now = datetime.now(timezone.utc)
        live = db.get(AgentLive, dev.id)
        if live is None:
            live = AgentLive(device_id=dev.id, org_id=dev.org_id, user_id=dev.user_id)
            db.add(live)
        last_beat = _aware(live.last_at)
        was_upd = (live.state or {}).get("update") if isinstance((live.state or {}).get("update"), dict) else {}
        live.last_at, live.ip, live.user_id = now, security.client_ip(request), dev.user_id
        live.state = {k: v for k, v in list(state.items())[:30] if isinstance(v, (str, int, float, bool, dict, list, type(None)))}
        dev.last_seen_at, dev.last_ip = now, live.ip
        if isinstance(state.get("app_version"), str) and state["app_version"]:
            if dev.app_version and dev.app_version != state["app_version"][:40]:
                server_event(db, dev, "app.version", now, {"from": dev.app_version, "to": state["app_version"][:40]})
            dev.app_version = state["app_version"][:40]
        upd = state.get("update") if isinstance(state.get("update"), dict) else {}
        if upd.get("state") == "failed" and (was_upd.get("state") != "failed" or was_upd.get("version") != upd.get("version")):
            server_event(db, dev, "update.failed", now, {"version": str(upd.get("version") or "")[:40], "error": str(upd.get("error") or "")[:200]})
        track_problem(db, dev, problem_of(live.state), now, last_beat)
        user, org = device_user_org(db, dev)
        data, ver = pol.effective(db, org, user.id)
        off = access_off(db, dev, user, org)
        cmds = []
        # No commands while access is off: they are not sent, so not marked as picked up either (the admin saw them
        # as delivered when they never left the server).
        for c in () if off else db.scalars(select(AgentCommand).where(AgentCommand.device_id == dev.id, AgentCommand.done_at.is_(None))
                                           .order_by(AgentCommand.created_at)):
            if c.expires_at and _aware(c.expires_at) <= now:
                continue
            if c.delivered_at and _aware(c.delivered_at) > now - timedelta(minutes=2):
                continue  # sent a moment ago; give the PC time to answer
            c.delivered_at = now
            cmds.append({"id": c.id, "type": c.type, "args": c.args or {}})
        out = {"server_time": int(now.timestamp()), "policy_ver": ver, "commands": cmds, "update": None,
               "access": {"ok": not off, "reason": off}, "next_s": heartbeat_seconds()}
        if off:
            db.commit()
            return out
        ring = data["settings"].get("update_ring", "everyone")
        best = release_for(db, dev, ring, str(state.get("app_version", "")))
        if best:
            try:
                manifest = sign_release(ForAgents(signer()), dev, best)
            except NotActivated:
                # An Admin Server whose certificate ended: no update now, but the heartbeat (commands, access, live
                # state) must still go through, or every PC with an update waiting looks offline and gets no sign-out.
                manifest = ""
            if manifest:
                out["update"] = {"version": best.version, "sha256": best.sha256, "size": best.size, "notes": best.notes,
                                 "kind": release_kind(best), "manifest": manifest}
        db.commit()
        return out

    # ---- uninstall ---------------------------------------------------------------------------------------------------
    @app.post("/v2/agent/uninstalled")
    async def uninstalled(request: Request, db: Session = Depends(get_db)):
        """ClearSpeak is being removed from this PC (its MSI runs `clearspeak.exe --uninstalled` as SYSTEM, which signs
        with the PC's own device key). The PC's license ends, so its seat is free; the person moves to Deactivated on the
        Agents page with all their calls, reports and logs; installing again with the installer's token brings them back.
        Not on an upgrade (the MSI skips it then). Once done the device key no longer works, so a second try gets 401."""
        dev, _ = await verify(request, db, 1024)
        mark_uninstalled(db, dev, datetime.now(timezone.utc))
        _log(db, request, dev.org_id, "agent_uninstall", dev.id, user_id=dev.user_id)
        db.commit()
        return {"ok": True}

    @app.post("/v2/agent/command-result")
    async def command_result(request: Request, db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, 8192)
        try:
            d = json.loads(raw)
            c = db.get(AgentCommand, str(d["id"]))
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, "Bad command result.") from None
        if c and c.device_id == dev.id and c.done_at is None:
            c.done_at, c.ok, c.detail = datetime.now(timezone.utc), bool(d.get("ok")), str(d.get("detail", ""))[:500]
        db.commit()
        return {}

    # ---- 6. recordings -----------------------------------------------------------------------------------------------
    @app.post("/v2/agent/recordings")
    async def recordings(request: Request, call_id: str, part: int, parts: int, sha256: str, format: str = "wav", start: int = 0,
                         duration_s: int = 0, db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, PART_BYTES + 1024)
        user, org = device_user_org(db, dev)
        data, _ = pol.effective(db, org, user.id)
        if data["settings"].get("recording", "never") == "never":
            # The rules say not to keep it: the PC may delete it ("complete"). A 403 here stopped the PC's whole upload
            # queue for good (it reads any error as "offline"), also for transcripts that are still allowed.
            return {"received": [], "complete": True, "dropped": True, "detail": "Call recording is switched off for this person."}
        if not (1 <= parts <= 10000 and 0 <= part < parts) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise HTTPException(422, "Bad part numbers or checksum.")
        fmt = format if format in ("wav", "opus", "ogg", "webm") else "bin"
        cid = safe(call_id, 80)
        # A call can have several recording files (ClearSpeak 0.3.7 starts a new one after a pause in the call), all with
        # the call's id: each file is its own row, told apart by its checksum. Before, a second file found the first
        # one complete and was answered "complete" unsaved, and the PC deleted it (10 Dec: 45 min of one call lost).
        rows = db.scalars(select(AgentFile).where(AgentFile.device_id == dev.id, AgentFile.kind == "recording",
                                                  AgentFile.call_id == cid).order_by(AgentFile.created_at)).all()
        row = next((r for r in rows if r.sha256 == sha256), None) or next((r for r in rows if not r.complete), None)
        if row is None:
            n = len(rows)
            row = AgentFile(org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, kind="recording", call_id=cid, fmt=fmt,
                            sha256=sha256, parts_total=parts, parts=[], start_ms=start, duration_s=max(0, duration_s),
                            name=f"{cid}-{n + 1}.{fmt}" if n else f"{cid}.{fmt}")
            db.add(row)
            db.flush()
        if row.complete:
            db.commit()
            return {"received": list(range(row.parts_total)), "complete": True}
        if row.sha256 != sha256 or row.parts_total != parts:  # the PC started over, or sends another file of the call
            row.sha256, row.parts_total, row.parts = sha256, parts, []
            row.fmt, row.start_ms, row.duration_s = fmt, start, max(0, duration_s)
        tmp = data_dir() / "parts" / row.id
        tmp.mkdir(parents=True, exist_ok=True)
        (tmp / f"{part:05d}").write_bytes(raw)
        got = sorted(set(row.parts or []) | {part})
        row.parts = got
        if len(got) == parts:
            when = datetime.fromtimestamp(start / 1000, timezone.utc) if start else datetime.now(timezone.utc)
            folder = data_dir() / "recordings" / safe(dev.org_id) / when.strftime("%Y/%m/%d")
            folder.mkdir(parents=True, exist_ok=True)
            final = folder / f"{safe(dev.id, 36)}_{safe(row.name.rsplit('.', 1)[0], 90)}.{fmt}"
            h = hashlib.sha256()
            with final.open("wb") as out:
                for n in range(parts):
                    chunk = (tmp / f"{n:05d}").read_bytes()
                    h.update(chunk)
                    out.write(chunk)
            for f in tmp.iterdir():
                f.unlink()
            tmp.rmdir()
            if h.hexdigest() != sha256:
                final.unlink(missing_ok=True)
                row.parts = []
                db.commit()
                raise HTTPException(422, "The recording did not arrive intact. Send it again.")
            row.complete, row.path, row.size = True, str(final), final.stat().st_size
        db.commit()
        return {"received": got, "complete": row.complete}

    # ---- 7. transcripts ------------------------------------------------------------------------------------------------
    @app.post("/v2/agent/transcripts")
    async def transcripts(request: Request, db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, 4 * 1024 * 1024)
        user, org = device_user_org(db, dev)
        data, _ = pol.effective(db, org, user.id)
        if not data["settings"].get("transcript_upload", False):
            # Not kept, as the rules say; answered (not 403) so the PC drops it and its upload queue goes on.
            return {"stored": False, "dropped": True, "detail": "Sending transcripts is switched off for this person."}
        try:
            d = json.loads(raw)
            cid = safe(str(d["call_id"]), 80)
            segs_in = d.get("segments") or []
            if not isinstance(segs_in, list):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, "Bad transcript.") from None
        hide = bool(data["settings"].get("transcript_mask", False))  # Policies > Recording: hide card and phone numbers
        segs = []
        for s in segs_in[:5000]:
            if not isinstance(s, dict):
                continue
            try:
                segs.append({"speaker": "caller" if s.get("speaker") == "caller" else "agent", "start_ms": int(s.get("start_ms", 0)),
                             "end_ms": int(s.get("end_ms", 0)), "text": (mask if hide else str)(str(s.get("text", ""))[:2000]),
                             "conf": float(s.get("conf", 0) or 0)})
            except (TypeError, ValueError):
                continue
        row = db.scalar(select(Transcript).where(Transcript.device_id == dev.id, Transcript.call_id == cid))
        if row is None:
            row = Transcript(org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, call_id=cid)
            db.add(row)
        try:
            t0 = max(0, int(d.get("start_ms") or 0))
        except (TypeError, ValueError):
            t0 = 0
        rec_starts = [r.start_ms or 0 for r in db.scalars(select(AgentFile).where(
            AgentFile.device_id == dev.id, AgentFile.kind == "recording", AgentFile.call_id == cid).order_by(AgentFile.created_at))]
        if any(isinstance(g, dict) and g.get("src") == "server" for g in (row.segments or [])):
            db.commit()  # this server already transcribed the whole call from its recordings (asr.py): a late part
            return {"stored": True}  # from the PC would only repeat lines; the PC may delete its copy
        row.lang, row.segments = str(d.get("lang", "en"))[:10], merge_transcript(row.segments or [], segs, t0, rec_starts)
        row.text = " ".join(str(g.get("text", "")) for g in row.segments)  # every part, for search
        db.commit()
        return {"stored": True}

    # ---- 8. live listen ---------------------------------------------------------------------------------------------------
    @app.post("/v2/agent/listen/{session}")
    async def listen_audio(session: str, request: Request, seq: int = 0, end: str = "", db: Session = Depends(get_db)):
        dev, raw = await verify(request, db, 256 * 1024)
        s = db.get(ListenSession, session)
        if not s or s.device_id != dev.id or s.ended_at is not None:
            db.commit()
            return {"continue": False}
        if end:  # the PC stopped sending, and says why (the call ended, the server could not be reached...)
            db.commit()
            LISTEN.end(session, end[:200])
            return {"continue": False}
        if LISTEN.abandoned(session):
            # The supervisor closed the page without pressing Stop: the agent must not keep seeing "Supervisor
            # listening", and the sound must not pile up in memory.
            s.ended_at = datetime.now(timezone.utc)
            db.commit()
            LISTEN.abandon(session, "nobody was listening any more (the listening page was closed)")
            return {"continue": False}
        db.commit()
        LISTEN.push(session, seq, raw)
        return {"continue": True}

    # ---- 9. updates ---------------------------------------------------------------------------------------------------------
    @app.get("/v2/updater/key")
    def updater_key():
        """This server's signing key, for the PCs' SYSTEM updater: it reaches this server only at the address IT set in
        HKLM, over HTTPS, and installs only releases signed with this key (see the app's updater.rs). Public."""
        return {"key": tokens.b64e(signer().public_key()), "alg": "ed25519"}

    @app.get("/v2/agent/update/{version}")
    async def update_file(version: str, request: Request, db: Session = Depends(get_db)):
        dev, _ = await verify(request, db, 0)
        r = db.scalar(select(Release).where(Release.org_id == dev.org_id, Release.version == version))
        pin = db.get(UpdatePin, dev.id)
        if r and r.ring == "off" and not (pin and pin.mode == "pin" and pin.version == r.version):
            r = None  # not offered to anyone yet, and not pinned for this PC
        db.commit()
        if not r or not Path(r.path).exists():
            raise HTTPException(404, "No such release.")
        return FileResponse(r.path, filename=r.filename or f"ClearSpeak-{r.version}.exe", media_type="application/octet-stream")

    @app.get("/v2/install/{sha256}")
    def install_file(sha256: str, db: Session = Depends(get_db)):
        """The installer the small web setup (ClearSpeak-WebSetup.exe, about 1 MB) downloads: an uploaded version, found
        by its SHA-256, which is built into that setup. Public, as the setup runs before the PC is set up: whoever has
        the setup file could have had the full installer, and the hash names one exact file. The setup checks the
        hash again before it runs the file."""
        sha256 = sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise HTTPException(404, "No such installer.")
        r = db.scalar(select(Release).where(Release.sha256 == sha256).order_by(Release.created_at.desc()).limit(1))
        if not r or not r.path or not Path(r.path).exists():
            raise HTTPException(404, "No such installer: upload this version on the Updates page.")
        name = r.filename if (r.filename or "").lower().endswith(".msi") else f"ClearSpeak-{r.version}.msi"
        return FileResponse(r.path, filename=name, media_type="application/octet-stream")


def queue_command(db: Session, dev: Device, ctype: str, args: dict, admin: AdminUser | None, hours: int | None = 24) -> AgentCommand:
    """Sign-out never expires; others (a message, a log request) are dropped after `hours` if the PC never came online."""
    if ctype not in COMMANDS:
        raise HTTPException(422, "Unknown command.")
    exp = None if ctype == "sign_out" or hours is None else datetime.now(timezone.utc) + timedelta(hours=hours)
    c = AgentCommand(org_id=dev.org_id, device_id=dev.id, type=ctype, args=args, created_by=admin.id if admin else None, expires_at=exp)
    db.add(c)
    db.flush()
    return c


def is_online(live: AgentLive | None) -> bool:
    return bool(live and _aware(live.last_at) > datetime.now(timezone.utc) - timedelta(seconds=online_seconds()))

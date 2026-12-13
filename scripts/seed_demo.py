#!/usr/bin/env python
"""DEV ONLY: fills an on-prem Admin Server database with realistic dummy data so a designer can preview every page.

Run from the ClearSpeakServer folder, always with the on-prem environment (never against the Cloud database):

    LICSRV_MODE=onprem LICSRV_DATABASE_URL=sqlite:///./onprem.db LICSRV_SERVER_KEY_FILE=./server.key \
        .venv/bin/python scripts/seed_demo.py            # (re)seed: removes the old demo rows first, so it can be repeated
    ... scripts/seed_demo.py --clean                      # remove all demo rows and files again
    ... scripts/seed_demo.py --keepalive                  # after seeding, keep the demo PCs "online" until Ctrl-C
    ... scripts/seed_demo.py --touch                      # only refresh the heartbeats once (PCs count as online for 90 s)

Everything it adds is recognisable: people and sign-ins use @demo.clearspeak.test, every id is derived from a fixed
namespace, events start with "demo-". It never touches application code and never signs anything. Sign in as
owner@demo.clearspeak.test / DemoPass-12345.

The organisation is the one the Cloud link already holds (an activated server keeps its own name, seats and Cloud link).
Only its plan features (and the message to agents) are filled in when they are empty; the originals are kept in
data/.demo_seed_backup.json and put back by --clean. Without a Cloud link a demo organisation and link are made.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import random
import sys
import time
import uuid
import wave
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

if os.environ.get("LICSRV_MODE") != "onprem" or "onprem" not in os.environ.get("LICSRV_DATABASE_URL", ""):
    sys.exit("Refusing to run: set LICSRV_MODE=onprem and LICSRV_DATABASE_URL=sqlite:///./onprem.db (never the Cloud database).")

from sqlalchemy import delete, select  # noqa: E402

from licsrv import security  # noqa: E402
from licsrv.agent2 import policy as pol  # noqa: E402
from licsrv.agent2.models import (AdminScope, AgentCommand, AgentEvent, AgentFile, AgentLive, EnrollToken, ListenSession, Policy,  # noqa: E402
                                  Release, Team, Transcript, UpdatePin, UserTeam, WindowsLogin)
from licsrv.config import settings  # noqa: E402
from licsrv.db import SessionLocal  # noqa: E402
from licsrv.models import ActivationCode, AdminUser, AuditLog, CloudLink, Device, License, Org, User  # noqa: E402

DOMAIN = "@demo.clearspeak.test"
PASSWORD = "DemoPass-12345"
NS = uuid.UUID("c1ea45ea-0000-4d0e-8000-00000000d3e0")
DATA = Path(settings.data_dir).resolve()
BACKUP = DATA / ".demo_seed_backup.json"
FEATURES = ["nc", "bvc", "accent"]
NOW = datetime.now(timezone.utc)
LOCAL_TZ = NOW.astimezone().tzinfo
rng = random.Random(20261210)


def did(kind: str, key) -> str:
    return str(uuid.uuid5(NS, f"{kind}:{key}"))


def ms(d: datetime) -> int:
    return int(d.timestamp() * 1000)


def ago(**kw) -> datetime:
    return NOW - timedelta(**kw)


# ---------------------------------------------------------------------------------------------------------------------
# The cast
# ---------------------------------------------------------------------------------------------------------------------
TEAMS = ["Billing support", "Technical support", "Sales retention"]

# kind: what the PC's heartbeat says. lic: (online?, days left) | "expired" | "revoked" | None.
PEOPLE = [
    dict(name="Priya Nair", team=0, kind="call", ver="0.3.5", lic=(True, 74), calls=8),
    dict(name="Marcus Johnson", team=0, kind="call", ver="0.3.5", lic=(True, 74), calls=7, dose_today=88),
    dict(name="Aisha Khan", team=0, kind="call", ver="0.3.5", lic=(True, 61), calls=9, dose_today=93),
    dict(name="Daniel Okafor", team=1, kind="error", ver="0.3.5", lic=(False, 6), calls=5),
    dict(name="Sofia Martinez", team=1, kind="attention", ver="0.3.5", lic=(True, 52), calls=6),
    dict(name="Arjun Mehta", team=1, kind="idle", ver="0.3.6", lic=(True, 88), calls=6, outbox=350),
    dict(name="Emily Carter", team=2, kind="idle", ver="0.3.4", lic=(True, 40), calls=5),
    dict(name="Kenji Tanaka", team=2, kind="offline_3h", ver="0.3.5", lic=(False, 11), calls=6),
    dict(name="Fatima Hussain", team=2, kind="offline_2d", ver="0.3.5", lic=(False, 25), calls=4, quiet_days=2),
    dict(name="Liam O'Brien", team=0, kind="offline_9d", ver="0.3.4", lic="expired", calls=5, quiet_days=9),
    dict(name="Chloe Dubois", team=1, kind=None, lic=None, code=True),
    dict(name="Rahul Verma", team=0, kind=None, lic=None),
    dict(name="Hannah Schmidt", team=2, kind="revoked", ver="0.3.4", lic="revoked", active=False, calls=4, quiet_days=21),
    dict(name="Tomasz Kowalski", team=None, kind=None, lic=None, active=False),
]
for i, p in enumerate(PEOPLE):
    first, last = p["name"].replace("'", "").lower().split()
    p["i"] = i
    p["email"] = f"{first}.{last}{DOMAIN}"
    p["win"] = f"acme\\{first}.{last}"
    p["uid"] = did("user", p["email"])
    p["dev"] = did("device", p["email"]) if p["kind"] else None
    p["lic_id"] = did("license", p["email"]) if p["lic"] else None
    p["host"] = f"ACME-PC-{140 + i * 7:04d}"

ADMINS = [  # key, name, role, scope (team indexes, rights)
    ("owner", "Demo Owner", "owner", None),
    ("admin", "Ravi Menon", "admin", None),
    ("supervisor", "Sandra Lopez", "supervisor", ([0, 1], ["listen", "download"])),
    ("auditor", "Greg Patel", "auditor", ([], [])),
]

APPS = [["eyeBeam"], ["eyeBeam"], ["eyeBeam"], ["Genesys Cloud"], ["eyeBeam", "Zoom"], ["Microsoft Teams"]]
VOICES = ["Ava (US)", "Ben (US)", "Maya (UK)", ""]
MICS = ["Jabra Evolve2 65 (USB)", "Poly Blackwire 3320", "Logitech H390 USB", "Plantronics Savi 8220", "Sennheiser SC 60"]
CPUS = ["Intel Core i5-1235U", "Intel Core i7-1165G7", "AMD Ryzen 5 5600U", "Intel Core i5-10210U"]


# ---------------------------------------------------------------------------------------------------------------------
# Conversations (customer-service calls)
# ---------------------------------------------------------------------------------------------------------------------
OPEN = [("agent", "Thank you for calling Brightline Communications, this is {agent}. Who am I speaking with?"),
        ("caller", "Hi, this is {cust}."),
        ("agent", "Thanks {first}. How can I help you today?")]

SCEN = {
    "billing_dispute": dict(
        reason="Billing dispute", summary="Customer was charged twice for the equipment fee on the last bill.",
        core=[("caller", "I'm calling about my bill. I was charged the equipment fee twice this month."),
              ("agent", "I'm sorry about that. Can I have the account number or the phone number on the account?"),
              ("caller", "The account number is [masked]."),
              ("agent", "Thank you. Let me pull up the last two statements. One moment please."),
              ("agent", "I can see it. The fourteen dollar equipment fee was billed on the third and again on the eighteenth."),
              ("caller", "Right, that's what I saw. I only have the one modem."),
              ("agent", "You're correct, and the second charge shouldn't be there.")],
        ok=[("agent", "I've reversed the duplicate charge and it will show as a credit on your next statement, within one billing cycle."),
            ("caller", "Okay, will I get anything in writing?"),
            ("agent", "Yes, you'll get an email confirmation in the next few minutes.")],
        bad=[("agent", "That charge was applied by our billing system and I can't reverse it from my side. I'll have to send this to our billing adjustments team."),
             ("caller", "How long will that take?"),
             ("agent", "They usually respond in three to five business days. I've logged the case and you'll get a call back.")],
        follow="Billing adjustments to review duplicate equipment fee"),
    "internet_outage": dict(
        reason="No internet service", summary="Customer's internet has been down since the morning; modem shows a blinking light.",
        core=[("caller", "My internet has been down since this morning and nothing I do brings it back."),
              ("agent", "I'm sorry to hear that. Let's see what we can do. What lights are showing on your modem right now?"),
              ("caller", "The power light is green, but the one that looks like a globe is blinking orange."),
              ("agent", "Okay, that tells me the modem isn't getting a signal. Could you unplug the power cord for thirty seconds and plug it back in?"),
              ("caller", "Sure. Okay, it's unplugged. Give me a second."),
              ("caller", "Alright, it's back on. The lights are cycling."),
              ("agent", "Great. I'm running a line test from here while it restarts.")],
        ok=[("agent", "The test is coming back clean now and I see the modem online with a good signal. Can you try loading a page?"),
            ("caller", "Yes, it works. Wow, okay. Thanks."),
            ("agent", "You're welcome. I also noted the account in case it drops again.")],
        bad=[("agent", "The line test shows a fault on the cable outside your home, so a restart won't fix it. I need to schedule a technician."),
             ("caller", "Ugh. When can someone come?"),
             ("agent", "The earliest is Thursday between eight and noon. I've booked that and you'll get a text confirmation.")],
        follow="Technician visit Thursday 8-12 for line fault"),
    "tv_problem": dict(
        reason="TV picture problem", summary="Pixelated picture on several channels on the living-room set top box.",
        core=[("caller", "The picture on my TV keeps freezing and breaking into little squares on a lot of channels."),
              ("agent", "That sounds frustrating. Is it every channel or only some of them?"),
              ("caller", "Mostly the news channels and the sports ones. The others look okay."),
              ("agent", "Understood. Which box is this, the one in the living room or the bedroom?"),
              ("caller", "The living room one. The bedroom is fine."),
              ("agent", "Thank you. I'm going to send a refresh signal to that box. It will restart on its own, so please don't unplug it.")],
        ok=[("agent", "The box is back up. Can you flip to one of those news channels for me?"),
            ("caller", "It looks clear now, no more squares."),
            ("agent", "Wonderful. If it comes back, call us and we'll replace the box.")],
        bad=[("agent", "It's still breaking up after the refresh, so I think the box itself is failing. I'll order a replacement."),
             ("caller", "Do I have to pay for that?"),
             ("agent", "No, it's covered. It ships in two business days with a prepaid label for the old one.")],
        follow="Replacement set top box shipped"),
    "new_service": dict(
        reason="New service enquiry", summary="Customer asked about a faster internet plan and bundle pricing.",
        core=[("caller", "Hi, I'm thinking of upgrading my internet. What speeds do you offer at my address?"),
              ("agent", "Happy to help with that. Could I get the service address, please?"),
              ("caller", "Forty two Maple Court, in the same zip as before."),
              ("agent", "Thanks. At that address I can offer five hundred megabit or a gigabit connection."),
              ("caller", "What's the difference in price?"),
              ("agent", "Five hundred is sixty nine ninety-nine a month, and the gigabit is eighty nine ninety-nine, both with a twelve month price lock.")],
        ok=[("caller", "Let's do the gigabit one then."),
            ("agent", "Perfect. I've scheduled the change for tomorrow and your new speed starts automatically, no technician needed."),
            ("caller", "Great, thank you.")],
        bad=[("caller", "That's more than I wanted to spend. I'll think about it."),
             ("agent", "Of course. I'll note the quote on your account, and it's valid for fourteen days."),
             ("caller", "Okay, I may call back next week.")],
        follow="Customer may call back about gigabit plan"),
    "equipment": dict(
        reason="Equipment replacement", summary="Customer's router overheats and reboots; needs a replacement.",
        core=[("caller", "My router gets really hot and restarts about once an hour. I think it's dying."),
              ("agent", "That can definitely happen with older units. How old is the router, roughly?"),
              ("caller", "We've had it for five or six years."),
              ("agent", "Then you're eligible for a free upgrade to our newer Wi-Fi 6 model."),
              ("caller", "Oh nice. Do I need to come into a store?"),
              ("agent", "No, we can mail it, or you can pick it up at any of our retail locations.")],
        ok=[("caller", "Mail it please."),
            ("agent", "Done. It should arrive in three business days. The box includes a setup guide and a return label.")],
        bad=[("agent", "I'm sorry, the new model is out of stock for shipping right now."),
             ("caller", "So what do I do?"),
             ("agent", "I'll put you on the back-order list and email you as soon as it ships. Meanwhile I've sent a cooling tip to your email.")],
        follow="Wi-Fi 6 router replacement"),
    "cancellation": dict(
        reason="Cancellation request", summary="Customer wanted to cancel due to price; retention offer discussed.",
        core=[("caller", "I want to cancel my service. The price keeps going up every year."),
              ("agent", "I understand, and I'm sorry to hear that. May I ask what you're paying now?"),
              ("caller", "Ninety-five a month for internet and TV. A competitor offered me seventy five."),
              ("agent", "Thanks for telling me. You've been with us for six years, so let me see what I can do before you decide."),
              ("agent", "I can lower the bundle to eighty one a month for the next twelve months and include the sports package at no charge.")],
        ok=[("caller", "Hmm, that's closer. Okay, I'll keep it for now."),
            ("agent", "Thank you, I appreciate that. I've applied the new rate starting this billing cycle.")],
        bad=[("caller", "No, I'd still rather go with the other company."),
             ("agent", "I understand. I'll process the cancellation. You'll need to return the equipment within thirty days to avoid a fee."),
             ("caller", "Fine, send me the instructions.")],
        follow="Cancellation processed, equipment return pending"),
    "login_help": dict(
        reason="Email login help", summary="Customer locked out of webmail after a password change.",
        core=[("caller", "I can't log in to my email. It keeps saying the password is wrong."),
              ("agent", "Let's fix that. Did you change the password recently?"),
              ("caller", "Yes, yesterday. I changed it on my phone but now nothing works on the computer."),
              ("agent", "That's a common one. Your computer's mail program is still using the old password.")],
        ok=[("agent", "Open the mail settings and update the saved password there. I'll walk you through it."),
            ("caller", "Okay, I found it. Typing it in now. Yes, it's syncing."),
            ("agent", "Excellent. You should be all set.")],
        bad=[("agent", "I'm not able to see the cause from here. I'll reset the mailbox and send a temporary password to your recovery number."),
             ("caller", "I don't have that number anymore."),
             ("agent", "In that case I'll need to verify you with a form, and I'm sending it to your alternate email now.")],
        follow="Identity form sent for mailbox recovery"),
}
SCEN_KEYS = list(SCEN)
SENT_LINES = {"negative": [("caller", "Honestly, this is the third time I've called about this and I'm really frustrated.")],
              "neutral": [],
              "positive": []}
SENT_END = {"positive": [("caller", "Thank you so much, you've been really helpful. Have a great day!"),
                         ("agent", "My pleasure, {first}. Thanks for choosing Brightline.")],
            "neutral": [("caller", "Okay. Thanks."), ("agent", "Is there anything else I can help you with today?"),
                        ("caller", "No, that's all."), ("agent", "Take care.")],
            "negative": [("caller", "I hope this actually gets sorted this time."),
                         ("agent", "I understand, and I'm sorry for the trouble. Thanks for your patience, {first}.")]}
FIRST = ["Jennifer", "Robert", "Maria", "Thomas", "Linda", "Carlos", "Susan", "James", "Patricia", "David", "Angela", "Michael", "Karen", "Brian", "Nancy"]
LAST = ["Walker", "Reyes", "Patel", "Brooks", "Nguyen", "Foster", "Murphy", "Bennett", "Collins", "Rivera", "Hughes", "Price"]


def dialogue(person: dict, scen: str, resolved: str, sentiment: str, r: random.Random) -> tuple[list[dict], dict]:
    """(segments, form answers) for one call. Timing follows the words (about 2.6 words a second) with short pauses."""
    s = SCEN[scen]
    cust = f"{r.choice(FIRST)} {r.choice(LAST)}"
    sub = dict(agent=person["name"].split()[0], cust=cust, first=cust.split()[0])
    turns = list(OPEN) + s["core"][:1] + SENT_LINES[sentiment] + s["core"][1:]
    turns += s["ok"] if resolved == "resolved" else s["bad"]
    turns += SENT_END[sentiment]
    segs, t = [], r.randint(900, 2500)
    for who, text in turns:
        text = text.format(**sub)
        dur = max(1400, int(len(text.split()) / 2.6 * 1000) + r.randint(-200, 400))
        segs.append({"speaker": who, "start_ms": t, "end_ms": t + dur, "text": text, "conf": round(r.uniform(0.86, 0.99), 2)})
        t += dur + r.randint(250, 1100)
        if r.random() < 0.08:
            t += r.randint(3000, 9000)  # a pause: hold, typing
    answers = {"caller_name": cust, "account_number": "[masked]" if "[masked]" in " ".join(x["text"] for x in segs) else "",
               "call_reason": scen, "resolution": resolved, "sentiment": sentiment, "follow_up": s["follow"] if resolved != "resolved" else "",
               "issue_summary": s["summary"]}
    return segs, answers


CALL_FORM = [
    {"key": "caller_name", "label": "Caller name", "type": "text", "options": [], "description": "Full name of the person calling"},
    {"key": "account_number", "label": "Account number", "type": "text", "options": [], "description": "Account number, if said"},
    {"key": "call_reason", "label": "Reason for the call", "type": "choice", "description": "Main reason for the call",
     "options": SCEN_KEYS},
    {"key": "resolution", "label": "Resolution", "type": "choice", "description": "How the call ended",
     "options": ["resolved", "unresolved", "escalated", "callback_scheduled"]},
    {"key": "sentiment", "label": "Customer sentiment", "type": "choice", "description": "How the customer felt at the end",
     "options": ["positive", "neutral", "negative"]},
    {"key": "follow_up", "label": "Follow-up needed", "type": "text", "options": [], "description": "Anything the agent promised to do next"},
    {"key": "issue_summary", "label": "Summary", "type": "text", "options": [], "description": "One sentence: what the customer wanted and what happened"},
]


# ---------------------------------------------------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------------------------------------------------
def write_wav(path: Path, seconds: float = 0.5) -> None:
    """A short silent stereo WAV (agent left, caller right), 8 kHz 16-bit: a real file the player and downloads can open."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(b"\x00\x00\x00\x00" * int(8000 * seconds))


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------------------------------------------------
# Wipe
# ---------------------------------------------------------------------------------------------------------------------
def wipe(db, org_id: str | None) -> None:
    admin_ids = list(db.scalars(select(AdminUser.id).where(AdminUser.email.like(f"%{DOMAIN}"))))
    user_ids = list(db.scalars(select(User.id).where(User.email.like(f"%{DOMAIN}"))))
    dev_ids = list(db.scalars(select(Device.id).where(Device.user_id.in_(user_ids)))) if user_ids else []
    team_ids = [did("team", n) for n in TEAMS]
    rel_ids = [did("release", v) for v in ("0.3.4", "0.3.5", "0.3.6")]
    for f in db.scalars(select(AgentFile).where(AgentFile.device_id.in_(dev_ids))) if dev_ids else []:
        if f.path:
            Path(f.path).unlink(missing_ok=True)
    for r in db.scalars(select(Release).where(Release.id.in_(rel_ids))):
        if r.path:
            Path(r.path).unlink(missing_ok=True)
    by_dev = [AgentFile, Transcript, AgentLive, AgentCommand, ListenSession, UpdatePin]
    for m in by_dev:
        if dev_ids:
            db.execute(delete(m).where(m.device_id.in_(dev_ids)))
    db.execute(delete(AgentEvent).where(AgentEvent.id.like("demo-%")))
    if dev_ids:
        db.execute(delete(AgentEvent).where(AgentEvent.device_id.in_(dev_ids)))
        db.execute(delete(AuditLog).where(AuditLog.target_id.in_(dev_ids)))
    if admin_ids:
        db.execute(delete(AuditLog).where(AuditLog.admin_id.in_(admin_ids)))
        db.execute(delete(Policy).where(Policy.updated_by.in_(admin_ids)))
        db.execute(delete(AdminScope).where(AdminScope.admin_id.in_(admin_ids)))
        db.execute(delete(EnrollToken).where(EnrollToken.created_by.in_(admin_ids)))
        db.execute(delete(ActivationCode).where(ActivationCode.created_by.in_(admin_ids)))
    if user_ids:
        db.execute(delete(Policy).where(Policy.scope == "user", Policy.scope_id.in_(user_ids)))
        for m in (License, ActivationCode, WindowsLogin, UserTeam):
            db.execute(delete(m).where(m.user_id.in_(user_ids)))
        db.execute(delete(Device).where(Device.user_id.in_(user_ids)))
    db.execute(delete(Policy).where(Policy.scope == "team", Policy.scope_id.in_(team_ids)))
    db.execute(delete(Release).where(Release.id.in_(rel_ids)))
    db.execute(delete(Team).where(Team.id.in_(team_ids)))
    if user_ids:
        db.execute(delete(User).where(User.id.in_(user_ids)))
    if admin_ids:
        db.execute(delete(AdminUser).where(AdminUser.id.in_(admin_ids)))
    db.commit()
    for sub in ("recordings", "logs", "releases"):  # empty folders left behind
        base = DATA / sub
        if base.exists():
            for p in sorted(base.rglob("*"), reverse=True):
                if p.is_dir() and not any(p.iterdir()):
                    p.rmdir()


def restore_org(db) -> None:
    if not BACKUP.exists():
        return
    b = json.loads(BACKUP.read_text())
    org, link = db.get(Org, b["org_id"]), db.get(CloudLink, 1)
    if org:
        org.features, org.agent_message = b["features"], b["agent_message"]
        if b.get("created"):
            db.delete(org)
    if link:
        if b.get("created"):
            db.delete(link)
        else:
            link.entitlement = b["entitlement"]
    db.commit()
    BACKUP.unlink()


# ---------------------------------------------------------------------------------------------------------------------
# Seed
# ---------------------------------------------------------------------------------------------------------------------
def org_and_link(db) -> Org:
    link = db.get(CloudLink, 1)
    org = db.get(Org, link.org_id) if link and link.org_id else None
    paid = NOW + timedelta(days=365)
    backup = {"org_id": "", "features": [], "agent_message": "", "entitlement": {}, "created": False}
    if org is None:  # no activated server: make a demo organisation and a healthy-looking link row
        oid = did("org", "demo")
        org = db.get(Org, oid) or Org(id=oid, name="Northwind Customer Care (demo)")
        org.edition, org.status, org.seats, org.paid_until, org.features = "onprem", "active", 25, paid, list(FEATURES)
        db.add(org)
        ent = {"org_id": oid, "name": org.name, "status": "active", "seats": 25, "features": FEATURES, "paid_until": paid.isoformat(),
               "token_days": 90, "cert_days": 30, "grace_days": 3}
        link = link or CloudLink(id=1)
        link.cloud_url, link.deployment_id, link.org_id, link.status = settings.cloud_url or "https://cloud.clearspeak.example", did("deployment", "demo"), oid, "active"
        link.chain, link.cert_exp, link.entitlement = ["DEMO-NOT-A-REAL-CERTIFICATE"], NOW + timedelta(days=24), ent
        link.last_checkin_at, link.last_error, link.message = NOW - timedelta(hours=3), "", ""
        db.add(link)
        backup.update(org_id=oid, created=True)
    else:
        backup.update(org_id=org.id, features=list(org.features or []), agent_message=org.agent_message or "", entitlement=dict(link.entitlement or {}))
        if not org.features:  # the demo needs the plan's features to show Noise / Voices / Accent
            org.features = list(FEATURES)
            link.entitlement = {**(link.entitlement or {}), "features": list(FEATURES)}
        if not org.agent_message:
            org.agent_message = "Reminder: run the pre-shift check before your first call."
        if not link.last_checkin_at or link.last_checkin_at.replace(tzinfo=timezone.utc) < NOW - timedelta(hours=20):
            link.last_checkin_at = NOW - timedelta(hours=3)
    if not BACKUP.exists():
        DATA.mkdir(parents=True, exist_ok=True)
        BACKUP.write_text(json.dumps(backup))
    db.commit()
    return org


def seed(db) -> dict:
    org = org_and_link(db)
    oid = org.id
    wipe(db, oid)
    info = {"org": org.name}

    # ---- sign-ins
    admins = {}
    for key, name, role, scope in ADMINS:
        a = AdminUser(id=did("admin", key), org_id=oid, email=f"{key}{DOMAIN}", name=name, role=role, password_hash=security.hash_password(PASSWORD),
                      totp_secret=security.new_totp_secret(), totp_enabled=False, must_change_password=False, active=True,
                      created_at=ago(days=120 if key == "owner" else rng.randint(20, 90)))
        db.add(a)
        admins[key] = a
        if scope:
            db.add(AdminScope(admin_id=a.id, team_ids=[did("team", TEAMS[i]) for i in scope[0]], rights=scope[1]))
    owner, admin = admins["owner"], admins["admin"]

    # ---- teams, people, Windows sign-ins
    teams = [Team(id=did("team", n), org_id=oid, name=n, created_at=ago(days=100)) for n in TEAMS]
    db.add_all(teams)
    for p in PEOPLE:
        db.add(User(id=p["uid"], org_id=oid, name=p["name"], email=p["email"], employee_id=f"E{1001 + p['i']}", active=p.get("active", True),
                    created_at=ago(days=rng.randint(60, 110))))
        if p["team"] is not None:
            db.add(UserTeam(user_id=p["uid"], team_id=teams[p["team"]].id))
        db.add(WindowsLogin(org_id=oid, windows_user=p["win"], user_id=p["uid"]))
    db.flush()

    # ---- policies
    pol.save(db, oid, "org", oid, {
        "features": {"nc": {"mode": "on", "default": True}, "bvc": {"mode": "agent", "default": True}, "accent": {"mode": "agent", "default": False}},
        "settings": {"preshift": "required", "recording": "agent", "transcript_upload": True, "form_upload": True, "call_form": "on",
                     "exposure_meter": "on", "shock_guard": "on", "outbox_mb": 200, "keep_days": 14, pol.FORM_FIELDS: CALL_FORM}}, owner.id)
    pol.save(db, oid, "team", teams[0].id, {"settings": {"recording": "always", "record_sides": "both", "speaker_noise": "on"}}, admin.id)
    pol.save(db, oid, "team", teams[1].id, {"features": {"accent": {"mode": "on", "default": True}},
                                            "settings": {"update_ring": "pilot", "echo_cancel": "on"}}, admin.id)
    pol.save(db, oid, "team", teams[2].id, {"settings": {"call_recording": "on", "can_quit": False, pol.FORM_FIELDS: pol.FORM_CRM[:10]}}, owner.id)
    pol.save(db, oid, "user", PEOPLE[3]["uid"], {"settings": {"preshift": "optional", "log_upload": True}}, admin.id)
    pol.save(db, oid, "user", PEOPLE[0]["uid"], {"features": {"accent": {"mode": "off"}}}, owner.id)

    # ---- licences, devices, live state
    live_kinds = {"call", "idle", "error", "attention"}
    info["devices"] = 0
    for p in PEOPLE:
        lic = p["lic"]
        if lic is None:
            if p.get("code"):
                db.add(ActivationCode(id=did("code", p["email"]), org_id=oid, user_id=p["uid"], code_hash=hashlib.sha256(p["email"].encode()).hexdigest(),
                                      features=FEATURES, days=90, created_by=admin.id, created_at=ago(days=1), expires_at=NOW + timedelta(days=6)))
            continue
        code = "-".join(secrets_hex(4) for _ in range(8)).upper()
        p["code"] = code
        issued = ago(days=rng.randint(20, 60))
        if lic == "expired":
            online, exp, status, reason = False, ago(days=4), "active", ""
        elif lic == "revoked":
            online, exp, status, reason = False, NOW + timedelta(days=30), "revoked", "user switched off"
        else:
            online, exp, status, reason = lic[0], NOW + timedelta(days=lic[1], hours=2), "active", ""
        db.add(License(id=p["lic_id"], org_id=oid, user_id=p["uid"], device_code=code, devices=[code], features=FEATURES, issued_at=issued,
                       expires_at=exp, status=status, revoked_reason=reason, issued_by=admin.id, token=f"demo.license.{p['lic_id']}", online=online))
        last_at = {"call": 8, "idle": 12, "error": 6, "attention": 9}.get(p["kind"])
        offline = {"offline_3h": timedelta(hours=3), "offline_2d": timedelta(days=2, hours=3), "offline_9d": timedelta(days=9, hours=5),
                   "revoked": timedelta(days=21)}.get(p["kind"])
        seen = NOW - timedelta(seconds=last_at) if last_at else NOW - offline
        p["seen"] = seen
        db.add(Device(id=p["dev"], org_id=oid, user_id=p["uid"], license_id=p["lic_id"], device_code=code, pubkey=secrets_b64(32),
                      status="revoked" if p["kind"] == "revoked" else "active", app_version=p["ver"], activated_at=issued + timedelta(hours=1),
                      last_seen_at=seen, last_ip=f"10.20.{p['i']}.{rng.randint(10, 240)}", last_ts=ms(seen)))
        info["devices"] += 1
        if p["kind"] == "revoked":
            continue
        st = {"state": "ok", "in_call": False, "call_app": "eyeBeam", "app_version": p["ver"], "features": {"nc": True, "bvc": True, "accent": p["i"] % 3 != 0},
              "accent_voice": VOICES[p["i"] % 3] if p["i"] % 3 else "", "outbox": p.get("outbox", rng.randint(0, 6)), "cpu_pct": rng.randint(6, 28),
              "speaker": {"on": True, "source": MICS[p["i"] % len(MICS)], "bvc_model": "bvc-2", "call_audio": True, "spk_nc": True,
                          "spk_bvc": p["i"] % 2 == 0, "spk_studio": False, "echo": True, "shock": True}}
        if p["kind"] == "call":
            st["in_call"] = True
        elif p["kind"] == "error":
            st.update(state="error", problem="Virtual microphone driver is missing: ClearSpeak Microphone not found")
            st["features"] = {"nc": False, "bvc": False, "accent": False}
        elif p["kind"] == "attention":
            st.update(state="attention", problem="Pre-shift check not done today", update={"state": "failed", "version": "0.3.6",
                                                                                                "error": "Installer exited with code 1603"})
        elif p["kind"] == "idle" and p["ver"] == "0.3.4":
            st["update"] = {"state": "downloading", "version": "0.3.5"}
        elif p["kind"].startswith("offline"):
            st["in_call"] = False
            st["features"] = {"nc": True, "bvc": True, "accent": False}
        db.add(AgentLive(device_id=p["dev"], org_id=oid, user_id=p["uid"], last_at=seen, state=st, ip=f"10.20.{p['i']}.{rng.randint(10, 240)}"))
    db.flush()

    # ---- updates
    rel_dir = DATA / "releases" / oid
    rel_dir.mkdir(parents=True, exist_ok=True)
    for ver, ring, notes, days in (("0.3.4", "off", "Fixes a crash when eyeBeam restarts during a call.", 75),
                                   ("0.3.5", "everyone", "Caller-side noise removal, echo removal and loud-sound protection. Call form on the PC.", 38),
                                   ("0.3.6", "pilot", "Faster accent start-up and a new hearing exposure meter. Pilot ring first.", 9)):
        path = rel_dir / f"{ver}_ClearSpeak-{ver}.exe"
        path.write_bytes(b"MZ" + b"DEMO-PLACEHOLDER-NOT-AN-INSTALLER" + bytes(rng.randrange(256) for _ in range(2048)))
        db.add(Release(id=did("release", ver), org_id=oid, version=ver, ring=ring, notes=notes, path=str(path), filename=path.name.split("_", 1)[1],
                       sha256=sha(path), size=path.stat().st_size, created_at=ago(days=days)))
    db.add(UpdatePin(device_id=PEOPLE[7]["dev"], org_id=oid, mode="hold", set_by=admin.id, set_at=ago(days=3)))
    db.add(UpdatePin(device_id=PEOPLE[8]["dev"], org_id=oid, mode="pin", version="0.3.4", set_by=admin.id, set_at=ago(days=5)))

    # ---- installer settings (downloads)
    for n, (name, team, uses, mx, valid, rev, days) in enumerate([
            ("Billing floor - spring intake", 0, 7, 0, 60, False, 90), ("Tech support pilot", 1, 5, 5, 30, False, 90),
            ("Sales retention - Q3", 2, 12, 0, -20, False, 60), ("Old contractor laptops", None, 2, 10, 90, True, 30)]):
        db.add(EnrollToken(id=did("token", n), org_id=oid, name=name, token_hash=hashlib.sha256(f"demo-token-{n}".encode()).hexdigest(), features=FEATURES,
                           days=days, team_id=teams[team].id if team is not None else None, max_uses=mx, uses=uses,
                           expires_at=NOW + timedelta(days=valid), revoked=rev, created_by=admin.id, created_at=ago(days=60 - n * 9)))

    # ---- events, calls, transcripts, recordings
    seq = {}
    counter = [0]
    events, transcripts, files, forms = [], [], [], 0

    def ev(p, typ, when: datetime, body: dict):
        counter[0] += 1
        seq[p["dev"]] = seq.get(p["dev"], 0) + 1
        events.append(AgentEvent(id=f"demo-{counter[0]:06d}", org_id=oid, device_id=p["dev"], user_id=p["uid"], seq=seq[p["dev"]], type=typ, ts=ms(when),
                                 received_at=when + timedelta(seconds=rng.randint(2, 90)), body=body))

    n_calls = n_rec = n_tr = 0
    for p in PEOPLE:
        if not p.get("dev"):
            continue
        quiet, dev_end = p.get("quiet_days", 0), None
        offset_max = 29
        for back in range(offset_max, quiet - 1, -1):
            day = (NOW - timedelta(days=back)).astimezone(LOCAL_TZ)
            if back > 25 and p["i"] % 3 == 0:
                continue
            weekend = day.weekday() >= 5
            n = rng.randint(0, 2) if weekend and rng.random() < 0.25 else (0 if weekend else max(1, p["calls"] + rng.randint(-3, 3)))
            if back == 0:
                n = max(2, n // 2) if p["kind"] in ("call", "idle", "error", "attention") else 0
            shift = day.replace(hour=8, minute=rng.randint(15, 59), second=0, microsecond=0)
            if n or back == 0:
                # pre-shift check at the start of the shift
                when = shift - timedelta(minutes=rng.randint(2, 9))
                if when <= NOW and not (back == 0 and p["kind"] == "attention"):
                    verdict = rng.choices(["good", "ok", "warn", "fail"], [78, 10, 9, 3])[0]
                    ev(p, "preshift", when, {"verdict": verdict, "speech_db": round(rng.uniform(-24, -16), 1), "noise_db": round(rng.uniform(-62, -44), 1),
                                              "clipping_pct": round(rng.uniform(0, 2.2), 1), "accent_ready": verdict != "fail"})
                if back and rng.random() < 0.3:
                    ev(p, "error", shift - timedelta(minutes=20), {"kind": "engine.start", "message": "ClearSpeak started"})
            cursor = shift + timedelta(minutes=rng.randint(10, 40))
            for _ in range(n):
                scen = rng.choice(SCEN_KEYS)
                resolved = "resolved" if rng.random() < 0.72 else rng.choice(["unresolved", "escalated", "callback_scheduled"])
                sentiment = rng.choices(["positive", "neutral", "negative"], [48, 32, 20])[0]
                if resolved != "resolved" and rng.random() < 0.6:
                    sentiment = "negative"
                if sentiment == "negative" and resolved == "resolved" and rng.random() < 0.5:
                    sentiment = "neutral"
                rich = back < 20 and rng.random() < 0.22
                rec_only = not rich and back < 20 and rng.random() < 0.05
                tr_only = not rich and not rec_only and back < 20 and rng.random() < 0.04
                if rich or tr_only:
                    segs, answers = dialogue(p, scen, "resolved" if resolved == "resolved" else "unresolved", sentiment, rng)
                    answers["resolution"] = resolved
                    secs = segs[-1]["end_ms"] // 1000 + rng.randint(2, 12)
                else:
                    segs, answers = None, None
                    secs = int(min(1800, max(75, rng.lognormvariate(5.6, 0.55))))
                start = cursor
                end = start + timedelta(seconds=secs)
                cursor = end + timedelta(minutes=rng.randint(1, 14))
                if end > NOW - timedelta(minutes=3):
                    start = NOW - timedelta(minutes=rng.randint(10, 400)) - timedelta(seconds=secs)
                    end = start + timedelta(seconds=secs)
                    if start < NOW.astimezone(LOCAL_TZ).replace(hour=0, minute=0, second=0, microsecond=0) and back == 0:
                        continue
                cid = f"{start:%Y%m%d-%H%M%S}-{rng.randint(1000, 9999)}"
                pct = {"nc": round(rng.uniform(70, 100), 1), "bvc": round(rng.uniform(40, 100), 1),
                       "accent": round(rng.uniform(55, 100), 1) if p["i"] % 3 else 0.0}
                if p["ver"] != "0.3.4":
                    pct.update(call_audio=round(rng.uniform(80, 100), 1), spk_nc=round(rng.uniform(60, 100), 1), spk_bvc=round(rng.uniform(0, 100), 1),
                               spk_studio=0.0, echo=round(rng.uniform(30, 100), 1), shock=round(rng.uniform(80, 100), 1))
                ev(p, "call.summary", end, {"call_id": cid, "start": ms(start), "duration_s": secs, "apps": rng.choice(APPS), "features_pct": pct,
                                           "accent_voice": VOICES[p["i"] % 3] if p["i"] % 3 else "", "mic": MICS[p["i"] % len(MICS)]})
                ev(p, "call.quality", end + timedelta(seconds=1), {"call_id": cid, "latency_p95_ms": rng.randint(18, 95), "dropouts": rng.choices([0, 1, 2, 5], [80, 12, 6, 2])[0],
                                                                     "clipping_pct": round(rng.uniform(0, 2.5), 1)})
                n_calls += 1
                if rich or rec_only:
                    folder = DATA / "recordings" / oid / start.astimezone(timezone.utc).strftime("%Y/%m/%d")
                    fp = folder / f"{p['dev']}_{cid}.wav"
                    write_wav(fp)
                    files.append(AgentFile(org_id=oid, device_id=p["dev"], user_id=p["uid"], kind="recording", name=f"{cid}.wav", day=f"{start:%Y-%m-%d}",
                                           call_id=cid, fmt="wav", path=str(fp), size=fp.stat().st_size, sha256=sha(fp), parts_total=1, parts=[0], complete=True,
                                           start_ms=ms(start), duration_s=secs, legal_hold=rng.random() < 0.03, created_at=end + timedelta(minutes=2)))
                    n_rec += 1
                if rich or tr_only:
                    transcripts.append(Transcript(org_id=oid, device_id=p["dev"], user_id=p["uid"], call_id=cid, lang="en", segments=segs,
                                                  text=" ".join(x["text"] for x in segs), created_at=end + timedelta(minutes=3)))
                    n_tr += 1
                    if rich:
                        ev(p, "call.form", end + timedelta(minutes=4), {"call_id": cid, "form": CALL_FORM, "fields": answers, "reviewed": rng.random() < 0.4,
                                                                        "status": "done", "model": "clearspeak-form-1b", "source": "pc"})
                        forms += 1
            # hearing dose at the end of the shift
            if n or back == 0:
                when = min(cursor + timedelta(minutes=5), NOW - timedelta(minutes=15 + p["i"]))
                dose = min(100.0, max(8.0, rng.gauss(52, 17)))
                if back == 0 and p.get("dose_today"):
                    dose = float(p["dose_today"])
                elif back == 0:
                    dose = min(dose, 70.0)
                if when > NOW - timedelta(minutes=1):
                    when = NOW - timedelta(minutes=15)
                ev(p, "exposure", when, {"dose_pct": round(dose, 1), "listen_minutes": round(dose * 2.4), "shocks_blocked": rng.choices([0, 1, 3, 6], [60, 25, 10, 5])[0]})
            if back % 2 == 0 and (n or back == 0):
                ev(p, "perf", shift + timedelta(hours=3), {"cpu_pct": rng.randint(5, 40), "ram_mb": rng.randint(180, 420), "engine_ms": rng.randint(4, 14)})
        # inventory when the PC last connected
        ev(p, "inventory", p["seen"] - timedelta(days=min(20, max(1, p["i"] + 3))) if p["kind"] != "revoked" else ago(days=29),
           {"hostname": p["host"], "windows_user": p["win"].upper(), "os": "Windows 11 Pro 23H2", "cpu": CPUS[p["i"] % len(CPUS)], "ram_mb": 8192 if p["i"] % 2 else 16384,
            "app_version": p["ver"]})

    # errors and PC problems (history, Reports "errors", Alerts "today")
    err = [("crash", "ClearSpeak stopped unexpectedly (exit code 0xC0000005)"),
           ("recording.caller_silent", "No sound from the caller side for the whole call (eyeBeam)"),
           ("recording.agent_silent", "The microphone level was zero for 2 min 10 s"),
           ("recording.caller_capture", "Could not open the call app's audio session (0x88890004)"),
           ("listen.refused", "Live listen ignored: no call in progress")]
    active = [p for p in PEOPLE if p.get("dev") and p["kind"] != "revoked"]
    for k in range(26):
        p = rng.choice(active)
        back = rng.uniform(0.2, 27)
        if p.get("quiet_days") and back < p["quiet_days"]:
            continue
        kind, msg = rng.choice(err)
        ev(p, "error", NOW - timedelta(days=back), {"kind": kind, "message": msg})
    pairs = [(3, "Virtual microphone driver is missing: ClearSpeak Microphone not found", "error", 16, 25),
             (4, "Microphone sends no sound", "attention", 9, 14), (1, "PC is saving CPU: audio may glitch", "attention", 5, 40),
             (5, "Accent could not start on this PC", "error", 3, 12), (2, "Background voice removal stopped", "error", 12, 7),
             (6, "Pre-shift check not done today", "attention", 7, 600), (0, "Microphone sends no sound", "attention", 2, 8)]
    for i, text, state, back, mins in pairs:
        p = PEOPLE[i]
        when = NOW - timedelta(days=back, hours=rng.randint(0, 6))
        ev(p, "status.problem", when, {"state": state, "problem": text})
        ev(p, "status.cleared", when + timedelta(minutes=mins), {"state": state, "problem": text})
    ev(PEOPLE[3], "status.problem", NOW - timedelta(minutes=40), {"state": "error", "problem": "Virtual microphone driver is missing: ClearSpeak Microphone not found"})
    ev(PEOPLE[4], "status.problem", NOW - timedelta(hours=2), {"state": "attention", "problem": "Pre-shift check not done today"})
    ev(PEOPLE[4], "update.failed", NOW - timedelta(hours=1, minutes=20), {"version": "0.3.6", "error": "Installer exited with code 1603"})
    for i, frm, to, back in ((5, "0.3.5", "0.3.6", 8), (0, "0.3.4", "0.3.5", 30 - 2), (1, "0.3.4", "0.3.5", 27), (2, "0.3.4", "0.3.5", 27), (7, "0.3.4", "0.3.5", 25)):
        ev(PEOPLE[i], "app.version", NOW - timedelta(days=back), {"from": frm, "to": to})
    db.add_all(events)
    db.add_all(transcripts)
    db.add_all(files)
    db.flush()

    # ---- PC log files (Logs > App log files)
    n_logs = 0
    for p in active:
        for back in range(1, 6):
            day = (NOW - timedelta(days=back)).strftime("%Y-%m-%d")
            fp = DATA / "logs" / oid / p["dev"] / f"{day}_clearspeak.log.gz"
            fp.parent.mkdir(parents=True, exist_ok=True)
            lines = [f"{day} 08:0{k}:{rng.randint(10, 59)} INFO engine ready, mic={MICS[p['i'] % len(MICS)]}" for k in range(3)]
            lines += [f"{day} 12:{rng.randint(10, 59)}:00 INFO call started app=eyeBeam", f"{day} 12:{rng.randint(10, 59)}:30 INFO call ended"]
            fp.write_bytes(gzip.compress(("\n".join(lines) + "\n").encode()))
            db.add(AgentFile(org_id=oid, device_id=p["dev"], user_id=p["uid"], kind="log", name="clearspeak", day=day, fmt="gz", path=str(fp),
                             size=fp.stat().st_size, sha256=sha(fp), parts_total=1, parts=[0], complete=True,
                             created_at=NOW - timedelta(days=back - 1, hours=-4)))
            n_logs += 1

    # ---- commands and listening
    def cmd(p, typ, args, back_h, by, delivered=True, done=True, ok=True, detail="", hours=24):
        created = NOW - timedelta(hours=back_h)
        db.add(AgentCommand(org_id=oid, device_id=p["dev"], type=typ, args=args, created_by=by.id, created_at=created, expires_at=created + timedelta(hours=hours),
                            delivered_at=created + timedelta(seconds=rng.randint(4, 14)) if delivered else None,
                            done_at=created + timedelta(seconds=rng.randint(15, 40)) if done and delivered else None, ok=ok if done and delivered else None, detail=detail))

    cmd(PEOPLE[0], "message", {"text": "Please finish your pre-shift check before the next call."}, 70, admin)
    cmd(PEOPLE[0], "refresh_policy", {}, 30, owner)
    cmd(PEOPLE[1], "collect_logs", {}, 52, admin, detail="12 files sent")
    cmd(PEOPLE[1], "message", {"text": "Great numbers this week, thank you!"}, 5, owner)
    cmd(PEOPLE[2], "message", {"text": "Your hearing dose is high today. Take a short break when you can."}, 0.5, admin)
    cmd(PEOPLE[3], "collect_logs", {}, 0.8, owner, delivered=True, done=True, ok=False, detail="Log folder is locked by another program")
    cmd(PEOPLE[3], "message", {"text": "Reinstall ClearSpeak to restore the microphone driver."}, 0.7, owner)
    cmd(PEOPLE[3], "sign_out", {}, 120, admin)
    cmd(PEOPLE[4], "refresh_policy", {}, 3, admin)
    cmd(PEOPLE[7], "message", {"text": "Please restart your PC to finish the update."}, 3, admin, delivered=False)
    cmd(PEOPLE[8], "collect_logs", {}, 40, owner, delivered=False, hours=1)
    cmd(PEOPLE[5], "fill_form", {"call_id": "20261203-101500-4411", "start_ms": ms(ago(days=7))}, 160, admin, detail="form sent")
    for n, (i, who, back_h, dur_m, ok) in enumerate([(1, "owner", 50, 6, True), (2, "supervisor", 28, 3, True), (0, "supervisor", 9, 1, False)]):
        p = PEOPLE[i]
        sid = did("listen", n)
        started = NOW - timedelta(hours=back_h)
        db.add(ListenSession(id=sid, org_id=oid, device_id=p["dev"], created_by=admins[who].id, created_at=started, ended_at=started + timedelta(minutes=dur_m)))
        cmd(p, "listen.start", {"session": sid}, back_h, admins[who], ok=ok, detail="" if ok else "not in a call", hours=1)

    # ---- audit log
    def audit(back_h, who, action, ttype="", tid="", **detail):
        db.add(AuditLog(ts=NOW - timedelta(hours=back_h), admin_id=who.id if who else None, org_id=oid, action=action, target_type=ttype, target_id=tid, detail=detail,
                        ip=f"10.20.0.{rng.randint(5, 60)}"))

    sup, aud = admins["supervisor"], admins["auditor"]
    audit(330, owner, "server_activate", "deployment", "demo")
    audit(329, owner, "login")
    audit(326, owner, "admin_create", "admin", admin.id, role="admin")
    audit(325, owner, "admin_create", "admin", sup.id, role="supervisor")
    audit(324, owner, "staff_scope", "admin", sup.id, rights="listen, download")
    for t in teams:
        audit(300, owner, "team_create", "team", t.id)
    for p in PEOPLE[:4]:
        audit(290, admin, "user_create", "user", p["uid"])
    audit(250, admin, "enroll_token_create", "enroll_token", did("token", 0), name="Billing floor - spring intake", max_uses=0)
    audit(249, admin, "enroll_token_create", "enroll_token", did("token", 1), name="Tech support pilot", max_uses=5)
    for p in PEOPLE[:9]:
        db.add(AuditLog(ts=p["seen"] - timedelta(days=20), admin_id=None, org_id=oid, action="agent_enrol", target_type="device", target_id=p["dev"], detail={}, ip="10.20.1.8"))
    audit(220, owner, "policy_save", "org", oid, scope="org", scope_id=oid)
    audit(200, admin, "policy_save", "team", teams[1].id, scope="team", scope_id=teams[1].id)
    audit(190, admin, "release_upload", "release", did("release", "0.3.5"), version="0.3.5", ring="everyone")
    audit(100, admin, "release_upload", "release", did("release", "0.3.6"), version="0.3.6", ring="pilot")
    audit(98, admin, "update_choice", "devices", PEOPLE[7]["dev"], choice="hold", pcs=1)
    audit(95, admin, "license_issue", "license", PEOPLE[3]["lic_id"], features="nc, bvc, accent", days=14)
    audit(70, admin, "command_message", "device", PEOPLE[0]["dev"], text="Please finish your pre-shift check before the next call.")
    audit(52, admin, "command_collect_logs", "device", PEOPLE[1]["dev"])
    audit(50, owner, "listen_start", "device", PEOPLE[1]["dev"], session=did("listen", 0))
    audit(49.9, owner, "listen_stop", "device", PEOPLE[1]["dev"], session=did("listen", 0))
    audit(28, sup, "listen_start", "device", PEOPLE[2]["dev"], session=did("listen", 1))
    audit(30, sup, "login")
    audit(26, aud, "login")
    audit(24, owner, "server_checkin")
    audit(20, aud, "recording_play", "agent_file", "demo")
    audit(18, admin, "device_revoke", "device", PEOPLE[12]["dev"], reason="user left the company")
    audit(17.9, admin, "license_revoke", "license", PEOPLE[12]["lic_id"], reason="user switched off")
    audit(17.8, admin, "user_deactivate", "user", PEOPLE[12]["uid"], revoked_licenses=1)
    audit(14, owner, "audit_export", rows=120)
    audit(9, sup, "listen_start", "device", PEOPLE[0]["dev"], session=did("listen", 2))
    audit(6, admin, "team_assign", "user", PEOPLE[11]["uid"], team_id=teams[0].id)
    audit(5, admin, "activation_code_create", "user", PEOPLE[10]["uid"], days=90)
    audit(4.5, None, "login_failed")
    audit(3, owner, "org_agent_settings", "org", oid, grace_days=3)
    audit(1, owner, "login")
    audit(0.9, owner, "policy_save", "user", PEOPLE[3]["uid"], scope="user", scope_id=PEOPLE[3]["uid"])
    db.commit()
    info.update(calls=n_calls, recordings=n_rec, transcripts=n_tr, forms=forms, events=len(events), logs=n_logs)
    return info


def secrets_hex(n: int) -> str:
    return "".join(rng.choice("0123456789ABCDEF") for _ in range(n))


def secrets_b64(n: int) -> str:
    import base64

    return base64.urlsafe_b64encode(bytes(rng.randrange(256) for _ in range(n))).decode().rstrip("=")


def touch(db) -> int:
    n = 0
    now = datetime.now(timezone.utc)
    for p in PEOPLE:
        if p.get("dev") and p["kind"] in ("call", "idle", "error", "attention"):
            lv = db.get(AgentLive, p["dev"])
            d = db.get(Device, p["dev"])
            if lv and d:
                lv.last_at = d.last_seen_at = now - timedelta(seconds=rng.randint(2, 12))
                n += 1
    db.commit()
    return n


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clean", action="store_true", help="remove the demo data (and restore the plan features / agent message)")
    ap.add_argument("--touch", action="store_true", help="only refresh the demo PCs' heartbeats")
    ap.add_argument("--keepalive", action="store_true", help="seed, then refresh the heartbeats every 20 s until Ctrl-C")
    a = ap.parse_args()
    with SessionLocal() as db:
        if a.clean:
            wipe(db, None)
            restore_org(db)
            print("Demo data removed.")
            return
        if a.touch:
            print(f"Refreshed {touch(db)} heartbeats.")
            return
        info = seed(db)
    print("Seeded:", json.dumps(info))
    print(f"Sign in as owner{DOMAIN} / {PASSWORD}  (also admin@, supervisor@, auditor@{DOMAIN[1:]} with the same password)")
    if a.keepalive:
        print("Keeping the demo PCs online; Ctrl-C to stop.")
        try:
            while True:
                time.sleep(20)
                with SessionLocal() as db:
                    touch(db)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

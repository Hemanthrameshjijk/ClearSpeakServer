"""Admin Server Overview ("/") and the Live agents page in the new layout: real numbers for each role, Supervisors only
their teams, no seat or licence figures for Supervisors and Auditors, and the Cloud dashboard unchanged."""

import re
import time
from datetime import datetime, timedelta, timezone

import pytest

from licsrv import keys, service
from licsrv.agent2.models import AgentEvent, AgentLive, Team, UserTeam
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import AdminUser, Device, License, User
from licsrv.onprem import link
from licsrv.ui2 import overview
from test_agent2_web import add_signin, csrf, web
from test_onprem import activate, make_onprem, server_code


@pytest.fixture()
def srv(world, monkeypatch, tmp_path):
    """An activated Admin Server for org A on the same database."""
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)
    server = keys.generate_provider()
    signer = link.ServerSigner(server, [])
    app = create_app(signer, mode="onprem")
    with SessionLocal() as db:
        link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
    yield dict(world, app=app)
    service.issue_guard, service.mode = None, "cloud"


def seed(world):
    """Day team: Asha (in a call), Bala (online, update failed, hearing dose 86%). Night: Chitra (error).
    No team: Dev (offline, licence ends in 5 days). Calls today: Asha 300 s + 600 s, Chitra 120 s."""
    now = datetime.now(timezone.utc)
    ms = int(time.time() * 1000) - 1000
    out = {}
    with SessionLocal() as db:
        org = world["org_a"]
        owner = db.query(AdminUser).filter(AdminUser.org_id == org, AdminUser.role == "owner").one()
        day, night = Team(org_id=org, name="Day"), Team(org_id=org, name="Night")
        db.add_all([day, night])
        db.flush()
        out["day"], out["night"] = day.id, night.id
        people = [("Asha Rao", day.id, {"state": "in_call", "in_call": True, "call_app": "eyeBeam", "features": {"nc": True, "bvc": True, "accent": False},
                                        "accent_voice": "My voice", "app_version": "0.3.2"}, 0, 400),
                  ("Bala K", day.id, {"state": "ok", "update": {"state": "failed", "version": "1.5.0", "error": "disk full"}}, 0, 400),
                  ("Chitra M", night.id, {"state": "error", "problem": "microphone disconnected"}, 0, 400),
                  ("Dev P", None, {"state": "ok"}, 600, 5)]
        for i, (name, team, state, age, days) in enumerate(people):
            u = User(org_id=org, name=name)
            db.add(u)
            db.flush()
            if team:
                db.add(UserTeam(user_id=u.id, team_id=team))
            lic = License(org_id=org, user_id=u.id, device_code=f"CODE{i}", devices=[], features=["nc"], expires_at=now + timedelta(days=days),
                          issued_by=owner.id, token="x")
            db.add(lic)
            db.flush()
            d = Device(org_id=org, user_id=u.id, license_id=lic.id, device_code=f"PCCODE{i:05d}", pubkey=f"k{i}")
            db.add(d)
            db.flush()
            db.add(AgentLive(device_id=d.id, org_id=org, user_id=u.id, last_at=now - timedelta(seconds=age), state=state))
            out[name.split()[0].lower()] = {"uid": u.id, "dev": d.id}
        ev = [("asha", "call.summary", {"duration_s": 300, "features_pct": {"nc": 100, "accent": 100}}),
              ("asha", "call.summary", {"duration_s": 600, "features_pct": {"nc": 100, "accent": 50}}),
              ("chitra", "call.summary", {"duration_s": 120, "features_pct": {"accent": 0}}),
              ("bala", "exposure", {"dose_pct": 86})]
        for n, (who, typ, body) in enumerate(ev):
            p = out[who]
            db.add(AgentEvent(id=f"e{n}", org_id=org, device_id=p["dev"], user_id=p["uid"], type=typ, ts=ms, body=body))
        db.commit()
    return out


def admin_row(email):
    db = SessionLocal()
    return db, db.query(AdminUser).filter(AdminUser.email == email).one()


def test_owner_numbers_are_real(srv):
    p = seed(srv)
    db, owner = admin_row("a@example.com")
    try:
        ov = overview.build(db, owner)
    finally:
        db.close()
    assert ov["counts"] == {"call": 1, "online": 1, "error": 1, "check": 0, "offline": 1} and ov["online"] == 3 and ov["attn"] == 1
    assert ov["calls_today"] == 3 and ov["talk_today"] == "17 min"
    teams = {t["name"]: t for t in ov["teams"]}
    assert teams["Day"] == {"name": "Day", "online": 2, "call": 1, "avg": "7:30", "accent": 67}
    assert teams["Night"] == {"name": "Night", "online": 1, "call": 0, "avg": "2:00", "accent": 0}
    assert teams["No team"]["online"] == 0 and teams["No team"]["avg"] == "-" and ov["show_accent"]
    texts = [(a["who"], a["text"], a["href"]) for a in ov["attention"]]
    assert texts[0] == ("Chitra M", "PC error: microphone disconnected", f"/live?pc={p['chitra']['dev']}")
    assert ("Bala K", "Hearing dose 86% of the daily limit", f"/reports/person/{p['bala']['uid']}") in texts
    assert ("1 PC", "Update 1.5.0 failed to install", "/updates") in texts
    assert ("1 licence", "End in the next 14 days", "/licenses") in texts
    assert sum(b["v"] for b in ov["bars"] if not b["later"]) == 3, "today's bars add up to today's calls"
    assert ov["server"]["cert"] is not None and ov["server"]["cert_ok"] and ov["server"]["checkin"] is not None

    c = web(srv, "a@example.com")
    page = c.get("/").text
    assert "Good " in page and "Calls per hour today" in page and "Teams now" in page and "This server" in page
    assert "/ 50" in page and "46 free" in page, "seats used of the plan's seats"
    assert "microphone disconnected" in page and "Hearing dose 86%" in page and "Certificate" in page
    assert "Last backup" not in page, "no backup data: not shown"
    part = c.get("/?part=1").text
    assert "<html" not in part and "Teams now" in part


def test_unlimited_seats_and_seven_day_average(srv, monkeypatch):
    seed(srv)
    monkeypatch.setattr(settings, "unlimited_seats", True)
    assert "Unlimited" in web(srv, "a@example.com").get("/").text
    now = datetime.now().astimezone()
    if now.hour >= 22:
        pytest.skip("needs a later hour today")
    later = now - timedelta(days=1) + timedelta(hours=1)
    with SessionLocal() as db:
        u = db.query(User).filter(User.name == "Asha Rao").one()
        d = db.query(Device).filter(Device.user_id == u.id).one()
        for i in range(7):
            db.add(AgentEvent(id=f"y{i}", org_id=srv["org_a"], device_id=d.id, user_id=u.id, type="call.summary",
                              ts=int(later.timestamp() * 1000), body={"duration_s": 60}))
        db.commit()
    overview._CACHE.clear()  # the page above cached the call figures for 30 s
    db, owner = admin_row("a@example.com")
    try:
        ov = overview.build(db, owner)
    finally:
        db.close()
    nxt = [b for b in ov["bars"] if b["h"] == later.hour]
    assert nxt and nxt[0]["later"] and nxt[0]["v"] == 1.0 and ov["has_later"], "7 calls in the last 7 days = 1 per day on average"
    assert ov["calls_today"] == 3, "yesterday's calls are not today's"


def test_supervisor_sees_only_their_team_and_no_seats(srv):
    p = seed(srv)
    sup = add_signin(srv, "supervisor", teams=[p["night"]])
    db, admin = admin_row("supervisor@example.com")
    try:
        ov = overview.build(db, admin)
    finally:
        db.close()
    assert ov["counts"] == {"call": 0, "online": 0, "error": 1, "check": 0, "offline": 0}
    assert ov["calls_today"] == 1 and [t["name"] for t in ov["teams"]] == ["Night"] and ov["server"] is None
    assert [a["who"] for a in ov["attention"]] == ["Chitra M"]
    page = sup.get("/").text
    assert "Chitra M" in page and "Asha" not in page and "Bala" not in page
    for hidden in ("Seats", "licence", "This server", "/ 50"):
        assert hidden not in page, hidden
    live = sup.get("/live").text
    assert "Chitra M" in live and "Asha" not in live and "Sign out PC" not in live and "Collect logs" not in live
    assert "Refresh rules now" in live


def test_auditor_overview_is_read_only(srv):
    p = seed(srv)
    aud = add_signin(srv, "auditor")
    page = aud.get("/").text
    assert "Calls per hour today" in page and "Seats" not in page and "This server" not in page
    assert 'href="/live' not in page, "Auditors cannot open Live agents"
    assert f"/reports/person/{p['chitra']['uid']}" in page


def test_live_page_rows_tabs_and_detail_card(srv):
    p = seed(srv)
    c = web(srv, "a@example.com")
    page = c.get(f"/live?pc={p['chitra']['dev']}").text
    assert re.search(r'<tr data-id="%s"[^>]*class="sel"' % p["chitra"]["dev"], page.replace("\n", " ")), "the asked PC is selected"
    assert "In a call<b>1</b>" in page and "Online<b>1</b>" in page and "Need attention<b>1</b>" in page and "Offline<b>1</b>" in page
    assert "microphone disconnected" in page and "eyeBeam" in page and 'class="chip feat off"' in page
    assert page.count("Listen to this call") == 1, "only the PC in a call, and the owner may listen"
    assert "Sign out PC" in page and "Every action is written to the audit log." in page and f"/reports/person/{p['asha']['uid']}" in page
    assert '<option value="-">No team</option>' in page
    r = c.post(f"/live/{p['asha']['dev']}/command", data={"csrf": csrf(c, "/live"), "type": "message", "text": "Hi"}, follow_redirects=False)
    assert f"pc={p['asha']['dev']}" in r.headers["location"], "back on the same PC"


def test_cloud_dashboard_is_unchanged(world):
    c = web(world, "a@example.com")
    page = c.get("/").text
    assert "seats in use" in page and "Calls per hour today" not in page

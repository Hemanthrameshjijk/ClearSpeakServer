"""Admin Server pages Policies, Alerts and Updates in the new layout: every policy setting still saves as before, alerts
come from real live status / events / licences and follow the sign-in's teams, Updates keeps uploads, rings and pins."""

import re
import time
from collections import namedtuple
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from conftest import PASSWORD
from licsrv import security
from licsrv.agent2 import policy as pol
from licsrv.agent2.models import AdminScope, AgentLive, Policy, Release, Team, UpdatePin, UserTeam
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import AdminUser, Device, License, Org, User
from licsrv.ui2 import control
from test_agent2 import Agent, make_token

Usage = namedtuple("Usage", "total used free")


def web(app, email):
    c = TestClient(app)
    assert c.post("/login", data={"email": email, "password": PASSWORD}, follow_redirects=False).status_code == 303
    return c


def csrf(c, path):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def signin(app, world, role, teams=()):
    with SessionLocal() as db:
        a = AdminUser(org_id=world["org_a"], email=f"{role}@example.com", role=role, password_hash=security.hash_password(PASSWORD),
                      totp_secret=security.new_totp_secret(), totp_enabled=False)
        db.add(a)
        db.flush()
        db.add(AdminScope(admin_id=a.id, team_ids=list(teams), rights=[]))
        db.commit()
    return web(app, f"{role}@example.com")


def rename(dev_id, name):
    with SessionLocal() as db:
        u = db.get(User, db.get(Device, dev_id).user_id)
        u.name = name
        db.commit()
        return u.id


@pytest.fixture()
def server(world, tmp_path, monkeypatch):
    """An Admin Server with three PCs: Ravi K (team Day), Meena R and Kavya T (no team)."""
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(control.shutil, "disk_usage", lambda path: Usage(100 * 2**30, 50 * 2**30, 50 * 2**30))
    app = create_app(world["provider"], mode="onprem")
    token = make_token(world)
    pcs = {}
    for name, win in (("Ravi K", "ACME\\ravi"), ("Meena R", "ACME\\meena"), ("Kavya T", "ACME\\kavya")):
        a = Agent(app)
        assert a.enrol(token, windows_user=win).status_code == 200
        pcs[name] = (a, rename(a.dev, name))
    with SessionLocal() as db:
        day = Team(org_id=world["org_a"], name="Day")
        db.add(day)
        db.flush()
        db.add(UserTeam(user_id=pcs["Ravi K"][1], team_id=day.id))
        db.commit()
        day_id = day.id
    return {"app": app, "pcs": pcs, "day": day_id, "owner": web(app, "a@example.com"), "world": world}


# ---- Alerts -------------------------------------------------------------------------------------------------------------
def seed_alerts(srv):
    ravi, meena, kavya = (srv["pcs"][n][0] for n in ("Ravi K", "Meena R", "Kavya T"))
    ravi.call("POST", "/v2/agent/heartbeat", {"state": "error", "problem": "Microphone disconnected", "app_version": "1.4.0"})
    now_ms = int(time.time() * 1000)
    ravi.call("POST", "/v2/agent/events", {"events": [
        {"id": "e-err-1", "seq": 1, "type": "error", "ts": now_ms - 60000, "body": {"kind": "mic", "message": "Headset unplugged"}},
        {"id": "e-dose-1", "seq": 2, "type": "exposure", "ts": now_ms - 120000, "body": {"dose_pct": 86}}]})
    meena.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "1.4.0"})
    kavya.call("POST", "/v2/agent/heartbeat", {"state": "ok", "outbox": 640, "app_version": "1.3.0",
                                               "update": {"state": "failed", "version": "1.4.0", "error": "disk full"}})
    with SessionLocal() as db:
        lv = db.get(AgentLive, meena.dev)
        lv.last_at = datetime.now(timezone.utc) - timedelta(days=3)
        org = db.get(Org, srv["world"]["org_a"])
        org.paid_until = datetime.now(timezone.utc) + timedelta(days=5, hours=2)
        owner = db.query(AdminUser).filter(AdminUser.org_id == org.id, AdminUser.role == "owner").one()
        db.add(License(org_id=org.id, user_id=srv["pcs"]["Kavya T"][1], device_code="OFF-1", devices=[], features=["nc"], issued_by=owner.id,
                       token="t", online=False, expires_at=datetime.now(timezone.utc) + timedelta(days=9, hours=1)))
        db.commit()


def test_alerts_come_from_live_status_events_and_licences(server):
    seed_alerts(server)
    page = server["owner"].get("/alerts").text
    text = re.sub(r"<a [^>]*>|</a>", "", page)  # names link to the person's report
    for words in ("Ravi K · PC error", "Microphone disconnected", "Meena R · PC offline", "Not heard from for 3 days",
                  "Kavya T · Update failed", "1.4.0: disk full", "Kavya T · Upload backlog", "640 events waiting",
                  "Ravi K · Hearing dose", "86% of the safe daily limit", "Kavya T · Licence ends soon", "Offline licence ends in 9 days",
                  "Subscription · Ends soon", "Ends in 5 days", "Headset unplugged", 'href="/updates"', 'href="/plan"', 'href="/licenses"'):
        assert words in (page if words.startswith("href") else text), words
    assert "Day" in page, "the team is shown next to the reason"
    errors = re.sub(r"<a [^>]*>|</a>", "", server["owner"].get("/alerts?tab=bad").text).split("Errors today")[0]
    assert "Ravi K · PC error" in errors and "Kavya T · Update failed" in errors and "Meena R · PC offline" not in errors
    checks = re.sub(r"<a [^>]*>|</a>", "", server["owner"].get("/alerts?tab=warn").text).split("Errors today")[0]
    assert "Meena R · PC offline" in checks and "Ravi K · PC error" not in checks
    assert ">Errors<b>2</b>" in page.replace("\n", "")


def test_alerts_clear_when_the_pc_is_fixed_and_link_to_the_person(server):
    """Alerts refresh themselves; a fixed PC problem leaves "Now" at its next heartbeat and shows as fixed under
    Errors today; names link to the person's report (also on Overview and People)."""
    ravi, uid = server["pcs"]["Ravi K"]
    owner = server["owner"]
    ravi.call("POST", "/v2/agent/heartbeat", {"state": "attention", "problem": "pre-shift check not done", "app_version": "0.3.4"})
    page = owner.get("/alerts").text
    now, today = page.split("Errors today")
    assert 'data-live="10"' in page and "Pre-shift check not done" in now and f'href="/reports/person/{uid}"' in now
    assert "Still now" in today
    assert f"/reports/person/{uid}" in owner.get("/").text and f"/reports/person/{uid}" in owner.get("/agents").text
    ravi.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "0.3.4"})
    now, today = owner.get("/alerts").text.split("Errors today")
    assert "Pre-shift check not done" not in now, "gone at once"
    assert "Pre-shift check not done" in today and "Fixed" in today and "Still now" not in today


def test_alerts_follow_the_supervisors_teams_and_open_for_every_role(server):
    seed_alerts(server)
    sup = signin(server["app"], server["world"], "supervisor", teams=[server["day"]])
    r = sup.get("/alerts", follow_redirects=False)
    assert r.status_code == 200, "supervisors may open Alerts"
    assert "Ravi K · PC error" in re.sub(r"<a [^>]*>|</a>", "", r.text) and "Headset unplugged" in r.text
    for other in ("Meena R", "Kavya T", "Subscription", "Licence ends soon", "Cloud link"):
        assert other not in r.text, other
    aud = signin(server["app"], server["world"], "auditor")
    page = aud.get("/alerts", follow_redirects=False)
    assert page.status_code == 200 and "Kavya T · Update failed" in re.sub(r"<a [^>]*>|</a>", "", page.text) and "/logs?user=" in page.text
    assert "Subscription · Ends soon" not in page.text, "server-wide items are for the owner and admins"


def test_alerts_show_cloud_link_problems(server):
    from licsrv.models import CloudLink

    with SessionLocal() as db:
        db.add(CloudLink(id=1, status="active", last_error="Could not reach the Cloud: timed out",
                         last_checkin_at=datetime.now(timezone.utc) - timedelta(days=2), cert_exp=datetime.now(timezone.utc) + timedelta(days=2)))
        db.commit()
    page = server["owner"].get("/alerts").text
    assert "Cloud link · Check-in failed" in page and "timed out" in page and "Server certificate ends soon" in page
    assert "Nothing needs a look" not in page


def test_alerts_empty_when_all_is_well(server):
    for a, _ in server["pcs"].values():
        a.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "1.4.0"})
    assert "Nothing needs a look" in server["owner"].get("/alerts").text


def test_alerts_warn_when_the_data_drive_fills_up(server, monkeypatch):
    monkeypatch.setattr(control.shutil, "disk_usage", lambda path: Usage(100 * 2**30, 91 * 2**30, 9 * 2**30))
    page = server["owner"].get("/alerts").text
    assert "Disk · Almost full" in page and "91% used" in page and "9 GB free" in page


# ---- Policies -----------------------------------------------------------------------------------------------------------
def test_policies_page_saves_every_setting_as_before(server):
    owner, world = server["owner"], server["world"]
    org = world["org_a"]
    page = owner.get("/policies").text
    for words in ("Rules for", "Whole organisation", "Day", "Features · Whole organisation", "Calls", "App", "Save rules", "Discard",
                  "Refresh rules on all PCs now", "Preview what a person gets", 'name="f_accent"', 'name="d_nc"', 'name="s_transcription"',
                  'name="s_call_recording"', 'name="s_recording"', 'name="app_password"', 'name="app_password_builtin"'):
        assert words in page, words
    for k in pol.SETTINGS:
        if k not in pol.SECRET_SETTINGS:
            assert f'name="s_{k}"' in page, k
    form = {"csrf": csrf(owner, "/policies"), "scope": "org", "f_nc": "on", "d_nc": "on", "f_bvc": "agent", "f_accent": "off",
            "s_settings_password": "false", "s_can_quit": "false", "s_preshift": "required", "s_recording": "agent",
            "s_transcript_upload": "true", "s_log_upload": "false", "s_outbox_mb": "120", "s_recording_disk_mb": "4096",
            "s_update_ring": "pilot", "s_show_listen_notice": "false", "s_transcription": "on", "s_call_recording": "off",
            "app_password": "Floor2-secret"}
    r = owner.post("/policies", data=form, follow_redirects=False)
    assert r.status_code == 303 and "15 seconds" in r.headers["location"].replace("%20", " ")
    with SessionLocal() as db:
        p = db.query(Policy).filter(Policy.org_id == org, Policy.scope == "org").one()
        s, f = p.data["settings"], p.data["features"]
    assert f["nc"] == {"mode": "on", "default": True} and f["bvc"]["mode"] == "agent" and f["accent"]["mode"] == "off"
    assert s["settings_password"] is False and s["can_quit"] is False and s["preshift"] == "required" and s["recording"] == "agent"
    assert s["transcript_upload"] is True and s["log_upload"] is False and s["outbox_mb"] == 120 and s["recording_disk_mb"] == 4096
    assert s["update_ring"] == "pilot" and s["show_listen_notice"] is False and s["transcription"] == "on" and s["call_recording"] == "off"
    assert s["settings_password_hash"].startswith("pbkdf2-sha256$")
    page = owner.get("/policies").text
    assert s["settings_password_hash"] not in page and "Custom password set" in page
    assert re.search(r'value="required"\s+checked', page) and re.search(r'value="on"\s+checked', page), "saved choices are shown ticked"
    # "Default" (inherit) clears a level's rule; out-of-range numbers are not stored.
    owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "org", "s_preshift": "inherit", "s_outbox_mb": "999999"})
    with SessionLocal() as db:
        s = db.query(Policy).filter(Policy.org_id == org, Policy.scope == "org").one().data["settings"]
    assert "preshift" not in s and "outbox_mb" not in s and "settings_password_hash" in s


def test_policies_team_and_person_levels(server):
    owner = server["owner"]
    team_page = owner.get(f"/policies?scope=team&id={server['day']}").text
    assert "Features · Day" in team_page and "what the organisation sets" in team_page and "As above" in team_page
    assert re.search(r'Day <span>1</span>', team_page), "the team shows how many people it has"
    r = owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "team", "sid": server["day"], "s_call_recording": "on"},
                   follow_redirects=False)
    assert r.status_code == 303
    ravi = server["pcs"]["Ravi K"][1]
    person = owner.get(f"/policies?scope=user&id={ravi}").text
    assert "Features · Ravi K" in person and "what Day sets" in person
    prev = owner.get(f"/policies?preview={ravi}").text
    assert "Preview: what Ravi K gets" in prev and "On, locked" in prev
    assert owner.get("/policies?scope=team").status_code == 200 and "Pick a team" in owner.get("/policies?scope=team").text
    refresh = owner.post("/policies/refresh", data={"csrf": csrf(owner, "/policies")}, follow_redirects=False)
    assert "Asked 3 PCs" in refresh.headers["location"].replace("%20", " ")


# ---- Updates ------------------------------------------------------------------------------------------------------------
def test_updates_page_releases_rings_pins_and_need_a_hand(server):
    owner = server["owner"]
    up = owner.post("/updates", data={"csrf": csrf(owner, "/updates"), "version": "1.4.0", "ring": "everyone", "notes": "Faster accent start"},
                    files={"file": ("ClearSpeak.msi", b"MSI" * 100, "application/octet-stream")}, follow_redirects=False)
    assert up.status_code == 303
    owner.post("/updates", data={"csrf": csrf(owner, "/updates"), "version": "1.5.0", "ring": "off", "notes": ""},
               files={"file": ("ClearSpeak.msi", b"MSI2" * 100, "application/octet-stream")})
    ravi, meena, kavya = (server["pcs"][n][0] for n in ("Ravi K", "Meena R", "Kavya T"))
    ravi.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"})
    meena.call("POST", "/v2/agent/heartbeat", {"app_version": "1.3.0", "update": {"state": "manual"}})
    kavya.call("POST", "/v2/agent/heartbeat", {"app_version": "1.3.0", "update": {"state": "failed", "version": "1.4.0", "error": "disk full"}})
    page = owner.get("/updates").text
    for words in ("Versions running now", "3 PCs", "<b>1.4.0</b> 1 PC", "<b>1.3.0</b> 2 PCs", "33% on the newest", "Releases", "Faster accent start",
                  "1 installed", "1 failed", "1 waiting", "No notes", "Need a hand", "Install of 1.4.0 failed: disk full",
                  "Waiting for the agent to click Update now", "Upload version", 'action="/updates"', 'enctype="multipart/form-data"',
                  'action="/updates/pcs"', "Hold on their current version"):
        assert words in page, words
    with SessionLocal() as db:
        rel = db.query(Release).filter(Release.version == "1.5.0").one()
        rid = rel.id
    assert re.search(r'value="off"\s+checked', page), "1.5.0 is offered to nobody"
    owner.post(f"/updates/{rid}/ring", data={"csrf": csrf(owner, "/updates"), "ring": "pilot"})
    with SessionLocal() as db:
        assert db.get(Release, rid).ring == "pilot"
    owner.post("/updates/pcs", data={"csrf": csrf(owner, "/updates"), "dev": [kavya.dev], "action": "pin", "version": "1.5.0"})
    with SessionLocal() as db:
        pin = db.get(UpdatePin, kavya.dev)
        assert pin.mode == "pin" and pin.version == "1.5.0"
    assert "Version 1.5.0" in owner.get("/updates").text

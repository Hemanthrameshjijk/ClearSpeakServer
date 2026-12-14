"""Admin Panel pages of Agent API v2: teams and roles, policies, downloads, live agents and commands, listen, logs,
reports, recordings and updates; and what Supervisors and Auditors may open."""

import hashlib
import re

import pytest
from fastapi.testclient import TestClient

from conftest import PASSWORD
from licsrv import security
from licsrv.agent2 import api, policy as pol
from licsrv.agent2.models import AdminScope, AgentCommand, AgentEvent, AgentFile, EnrollToken, ListenSession, Release, Team, UserTeam
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.models import AdminUser, Device
from test_agent2 import Agent, make_token


def web(world, email):
    c = TestClient(world["app"])
    assert c.post("/login", data={"email": email, "password": PASSWORD}, follow_redirects=False).status_code == 303
    return c


def csrf(c, path):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def add_signin(world, role, rights=(), teams=()):
    with SessionLocal() as db:
        a = AdminUser(org_id=world["org_a"], email=f"{role}@example.com", role=role, password_hash=security.hash_password(PASSWORD),
                      totp_secret=security.new_totp_secret(), totp_enabled=False)
        db.add(a)
        db.flush()
        db.add(AdminScope(admin_id=a.id, team_ids=list(teams), rights=list(rights)))
        db.commit()
    return web(world, f"{role}@example.com")


@pytest.fixture()
def setup(world, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    a = Agent(world["app"])
    assert a.enrol(make_token(world)).status_code == 200
    owner = web(world, "a@example.com")
    return world, a, owner


def test_every_page_opens_for_the_owner(setup):
    world, agent, owner = setup
    for path in ("/teams", "/policies", "/policies?scope=team", "/policies?scope=user", "/downloads", "/live", "/live?fragment=1", "/logs",
                 "/logs?tab=files", "/reports", "/recordings", "/updates"):
        r = owner.get(path)
        assert r.status_code == 200, (path, r.status_code)
    assert "Live agents" in owner.get("/").text


def test_teams_assignment_and_policy_by_form(setup):
    world, agent, owner = setup
    owner.post("/teams", data={"csrf": csrf(owner, "/teams"), "name": "Night"})
    with SessionLocal() as db:
        team = db.query(Team).one()
        uid = db.get(Device, agent.dev).user_id
    owner.post("/teams/assign", data={"csrf": csrf(owner, "/teams"), "user_id": uid, "team_id": team.id})
    with SessionLocal() as db:
        assert db.get(UserTeam, uid).team_id == team.id
    r = owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "team", "sid": team.id, "f_accent": "off", "f_nc": "on",
                                      "d_nc": "on", "s_recording": "always", "s_outbox_mb": ""}, follow_redirects=False)
    assert r.status_code == 303
    doc = pol.verify(agent.call("POST", "/v2/agent/policy", {}).json()["policy"], world["provider"].public_key())
    assert doc["features"]["accent"]["mode"] == "off" and doc["features"]["nc"]["mode"] == "on" and doc["settings"]["recording"] == "always"
    assert "Preview" in owner.get(f"/policies?preview={uid}").text


def test_downloads_makes_a_token_that_enrols(setup):
    world, agent, owner = setup
    page = owner.post("/downloads", data={"csrf": csrf(owner, "/downloads"), "name": "Floor 2", "days": 30, "features": ["nc"], "max_uses": 5}).text
    token = re.search(r"(CSE1-[A-Za-z0-9_\-]+)", page).group(1)
    assert "server_url" in page and "enroll_token" in page
    other = Agent(world["app"])
    assert other.enrol(token, windows_user="ACME\\new").status_code == 200
    with SessionLocal() as db:
        row = db.query(EnrollToken).filter(EnrollToken.name == "Floor 2").one()
        assert row.uses == 1
        rid = row.id
    owner.post(f"/downloads/{rid}/revoke", data={"csrf": csrf(owner, "/downloads")})
    assert Agent(world["app"]).enrol(token, windows_user="ACME\\x").status_code == 400


def test_live_system_health_says_why_a_pc_struggles(setup):
    world, agent, owner = setup
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "1.4.0"})
    assert "Needs ClearSpeak 3.7.1" in owner.get("/live").text, "an older app sends no health"
    why = ("the PC is struggling: ClearSpeak is saving CPU (step 1 for 4 min) because the accent near its CPU limit for 5 s; "
           "paused: Studio; Transcript catches up later; the accent stays on. PC: CPU 97% (chrome.exe 52%, ClearSpeak 14%); "
           "memory 88% used (960 MB free of 8000 MB), most by chrome.exe 2300 MB")
    agent.call("POST", "/v2/agent/heartbeat", {
        "state": "attention", "problem": why, "app_version": "1.4.0", "features": {"accent": True},
        "health": {"cpu": 97.0, "clearspeak_cpu": 14.0, "ram": 88, "ram_total_mb": 8000, "ram_free_mb": 960,
                   "top_cpu": [["chrome.exe", 52.0], ["ms-teams.exe", 9.5]], "top_ram": [["chrome.exe", 2300]],
                   "power": "on battery 40%", "cores": 4},
        "saving": {"step": 1, "secs": 240, "why": "the accent near its CPU limit for 5 s"}})
    page = owner.get("/live").text
    assert "Overloaded" in page and "chrome.exe 52%" in page and "only 4 CPU cores" in page and "on battery 40%" in page
    assert "most by chrome.exe 2300 MB" in page, "the whole reason, not cut at 200 characters"
    assert "The accent stays on" in page and "Saving CPU, step 1" in page
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    now = owner.get(f"/reports/person/{uid}?part=now").text
    assert "PC is struggling" in now and "chrome.exe" in now and "Close or limit those programs" in now


def test_health_now_reads_only_what_it_knows():
    from licsrv.agent2 import problems
    assert problems.health_now({}) is None
    calm = problems.health_now({"health": {"cpu": 20, "clearspeak_cpu": 9, "ram": 50, "cores": 8, "power": "plugged in"}})
    assert calm["level"] == "ok" and calm["verdict"] == "Running normally" and calm["saving"] is None
    blip = problems.health_now({"health": {"cpu": 30, "ram": 40, "top_cpu": "junk"}, "saving": {"step": 1, "secs": 50}})
    assert blip["top_cpu"] == [] and "briefly busy" in blip["verdict"]
    assert problems.health_now({"health": {"cpu": "x", "ram": 500}})["ram"] == 100


def test_live_page_commands_and_listen(setup):
    world, agent, owner = setup
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "in_call": True, "call_app": "Teams", "features": {"nc": True}, "app_version": "1.4.0"})
    page = owner.get("/live").text
    assert 'class="local"' in page, "times are sent in UTC for the browser to show locally"
    agent.call("POST", "/v2/agent/heartbeat", {"state": "error", "problem": "no virtual microphone (cable or driver missing)", "app_version": "1.4.0"})
    assert "no virtual microphone" in owner.get("/live").text, "the reason is shown under Error"
    agent.call("POST", "/v2/agent/heartbeat", {"state": "error", "app_version": "1.4.0"})
    assert "Reason not sent" in owner.get("/live").text
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "in_call": True, "call_app": "Teams", "features": {"nc": True}, "app_version": "1.4.0"})
    assert "In a call" in page and "Teams" in page and "Listen to this call" in page
    owner.post(f"/live/{agent.dev}/command", data={"csrf": csrf(owner, "/live"), "type": "message", "text": "Hello"})
    cmds = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["commands"]
    assert cmds[0]["type"] == "message" and cmds[0]["args"]["text"] == "Hello"
    r = owner.post(f"/live/{agent.dev}/listen", data={"csrf": csrf(owner, "/live")}, follow_redirects=False)
    sid = r.headers["location"].rsplit("/", 1)[1]
    assert agent.call("POST", f"/v2/agent/listen/{sid}?seq=1", b"\x10\x00" * 64, content_type="application/octet-stream").json()["continue"]
    audio = owner.get(f"/listen/{sid}/audio?after=0")
    assert audio.headers["X-Seq"] == "1" and len(audio.content) == 128
    owner.post(f"/listen/{sid}/stop", data={"csrf": csrf(owner, f"/listen/{sid}")})
    assert not agent.call("POST", f"/v2/agent/listen/{sid}?seq=2", b"\x00\x00", content_type="application/octet-stream").json()["continue"]
    with SessionLocal() as db:
        assert db.get(ListenSession, sid).ended_at is not None
        assert db.query(AgentCommand).filter(AgentCommand.type == "listen.stop").count() == 1


def test_logs_reports_and_csv(setup):
    world, agent, owner = setup
    import time

    now = int(time.time() * 1000)
    agent.call("POST", "/v2/agent/events", {"events": [
        {"id": "a1", "seq": 1, "type": "call.summary", "ts": now, "body": {"duration_s": 600, "features_pct": {"nc": 50, "accent": 100}}},
        {"id": "a2", "seq": 2, "type": "preshift", "ts": now, "body": {"verdict": "good"}},
        {"id": "a3", "seq": 3, "type": "exposure", "ts": now, "body": {"dose_pct": 85}}]})
    rep = owner.get("/reports").text
    assert ">10<" in rep and "50%" in rep and "100%" in rep and "1/1" in rep
    assert "call.summary" in owner.get("/logs").text
    csvtext = owner.get("/logs?export=1").text
    assert csvtext.startswith("time (UTC+05:30),person,type,what") and "preshift" in csvtext
    assert owner.get("/reports?export=1").text.startswith("person,calls")


def test_recordings_rights_and_audit(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        pol.save(db, dev.org_id, "org", dev.org_id, {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
    blob = b"RIFF....WAVE" + bytes(1000)
    sha = hashlib.sha256(blob).hexdigest()
    agent.call("POST", f"/v2/agent/recordings?call_id=c1&part=0&parts=1&sha256={sha}&duration_s=75", blob, content_type="application/octet-stream")
    agent.call("POST", "/v2/agent/transcripts", {"call_id": "c1", "segments": [{"speaker": "caller", "start_ms": 0, "end_ms": 900, "text": "refund please"}]})
    with SessionLocal() as db:
        rid = db.query(AgentFile).filter(AgentFile.kind == "recording").one().id
    assert "1:15" in owner.get("/recordings").text
    assert rid in owner.get("/recordings?q=refund").text and rid not in owner.get("/recordings?q=banana").text
    assert "refund please" in owner.get(f"/recordings/{rid}").text
    assert owner.get(f"/recordings/{rid}/audio").content == blob
    auditor = add_signin(world, "auditor")
    assert auditor.get(f"/recordings/{rid}/audio").status_code == 403, "no listen right"
    owner.post(f"/recordings/{rid}/hold", data={"csrf": csrf(owner, f"/recordings/{rid}")})
    r = owner.post(f"/recordings/{rid}/delete", data={"csrf": csrf(owner, f"/recordings/{rid}")}, follow_redirects=False)
    assert "legal" in r.headers["location"].lower()
    owner.post(f"/recordings/{rid}/hold", data={"csrf": csrf(owner, f"/recordings/{rid}")})
    owner.post(f"/recordings/{rid}/delete", data={"csrf": csrf(owner, f"/recordings/{rid}")})
    with SessionLocal() as db:
        assert db.get(AgentFile, rid) is None
    assert "recording_play" in owner.get("/audit").text
    assert "data-drp" in owner.get("/audit").text and "recording_play" not in owner.get("/audit?from=2001-01-01&to=2001-01-02").text, "audit has the date picker and a past range hides today's entries"
    assert "recording_play" in owner.get("/audit?days=0").text


def test_updates_upload_and_ring(setup):
    world, agent, owner = setup
    r = owner.post("/updates", data={"csrf": csrf(owner, "/updates"), "version": "1.5.0", "ring": "pilot", "notes": "Faster accent"},
                   files={"file": ("ClearSpeakSetup.exe", b"MZ new build", "application/octet-stream")}, follow_redirects=False)
    assert "uploaded" in r.headers["location"]
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"] is None, "pilot only"
    with SessionLocal() as db:
        rel = db.query(Release).one()
    owner.post(f"/updates/{rel.id}/ring", data={"csrf": csrf(owner, "/updates"), "ring": "everyone"})
    up = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"]
    assert up["version"] == "1.5.0" and up["sha256"] == hashlib.sha256(b"MZ new build").hexdigest()


def test_admin_picks_each_pcs_version_rolls_back_and_holds(setup):
    """Per PC: install an exact version (also older), hold, or follow the ring; the PC gets a release note signed by the
    server key, which its SYSTEM updater checks before installing."""
    import json
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    world, agent, owner = setup
    up = lambda v: owner.post("/updates", data={"csrf": csrf(owner, "/updates"), "version": v, "ring": "off"},
                              files={"file": ("ClearSpeak.msi", f"MSI {v}".encode(), "application/octet-stream")})
    up("0.2.0"), up("0.1.5")
    beat = lambda v: agent.call("POST", "/v2/agent/heartbeat", {"app_version": v}).json()["update"]
    assert beat("0.1.0") is None, "offered to nobody yet"
    page = owner.get("/updates").text
    assert "0.1.0" in page and "Ring: Everyone" in page and "Up to date" in page
    pick = lambda action, version="": owner.post("/updates/pcs", data={"csrf": csrf(owner, "/updates"), "dev": agent.dev, "action": action,
                                                                         "version": version}, follow_redirects=False)
    assert "will get version 0.2.0" in pick("pin", "0.2.0").headers["location"].replace("%20", " ")
    u = beat("0.1.0")
    assert u["version"] == "0.2.0" and u["kind"] == "msi"
    body, sig = u["manifest"][len(api.UPDATE_PREFIX):].split(".")
    raw = api.tokens.b64d(body)
    key = api.tokens.b64d(TestClient(world["app"]).get("/v2/updater/key").json()["key"])
    assert key == world["app"].state.keys.public_key(), "the updater fetches the same key"
    Ed25519PublicKey.from_public_bytes(key).verify(api.tokens.b64d(sig), raw)
    doc = json.loads(raw)
    assert doc["dev"] == agent.dev and doc["version"] == "0.2.0" and doc["sha256"] == hashlib.sha256(b"MSI 0.2.0").hexdigest()
    assert agent.call("GET", "/v2/agent/update/0.2.0").content == b"MSI 0.2.0", "pinned: downloadable though offered to nobody"
    assert agent.call("GET", "/v2/agent/update/0.1.5").status_code == 404, "not pinned, not offered"
    assert "0.2.0 offered" in owner.get("/updates").text
    agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.1.0", "update": {"state": "failed", "version": "0.2.0", "error": "disk full"}})
    assert "failed: disk full" in owner.get("/updates").text
    assert beat("0.2.0") is None, "has the pinned version"
    pick("pin", "0.1.5")
    assert beat("0.2.0")["version"] == "0.1.5", "roll back to an older version"
    pick("hold")
    assert beat("0.1.0") is None and "Hold on this version" in owner.get("/updates").text
    pick("ring")
    assert beat("0.1.0") is None, "back on the ring, and neither version is offered to it"
    assert "Pick a version" in owner.post("/updates/pcs", data={"csrf": csrf(owner, "/updates"), "dev": agent.dev, "action": "pin", "version": "9.9"},
                                          follow_redirects=False).headers["location"].replace("%20", " ")


def test_only_what_i_pick_gets_no_ring_updates_and_says_so(setup):
    """Update ring "Only what I pick" (stored as "pinned"): no version offered to a ring reaches the PC; one the admin
    picks for it does. The Policies page explains each choice and the Updates page shows the same words."""
    from test_agent2 import set_policy
    world, agent, owner = setup
    owner.post("/updates", data={"csrf": csrf(owner, "/updates"), "version": "2.0.0", "ring": "everyone"},
               files={"file": ("ClearSpeak.msi", b"MSI 2.0.0", "application/octet-stream")})
    set_policy(agent.dev, "org", {"settings": {"update_ring": "pinned"}})
    beat = lambda v: agent.call("POST", "/v2/agent/heartbeat", {"app_version": v}).json()["update"]
    assert beat("1.0.0") is None, "offered to Everyone, but this PC takes only what the admin picks"
    assert "Ring: Only what I pick" in owner.get("/updates").text
    owner.post("/updates/pcs", data={"csrf": csrf(owner, "/updates"), "dev": agent.dev, "action": "pin", "version": "2.0.0"})
    assert beat("1.0.0")["version"] == "2.0.0", "picked for this PC"
    page = owner.get("/policies").text
    assert "Only what I pick" in page and "no automatic updates" in page and 'href="/updates"' in page
    assert "Pinned" not in page


def test_person_report_shows_settings_talk_time_features_and_calls(setup):
    import time as _t
    world, agent, owner = setup
    now = int(_t.time() * 1000)
    ev = lambda i, secs, nc, bvc, acc: {"id": f"cs{i}", "seq": i, "type": "call.summary", "ts": now - i * 60_000,
                                        "body": {"call_id": f"call-{i}", "duration_s": secs, "apps": ["eyeBeam.exe"],
                                                 "features_pct": {"nc": nc, "bvc": bvc, "accent": acc}, "accent_voice": "american_male_1",
                                                 "mic": "Jabra Evolve 20"}}
    agent.call("POST", "/v2/agent/events", {"events": [ev(1, 1800, 100, 50, 100), ev(2, 1800, 100, 0, 0)]})
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "features": {"nc": True, "bvc": False, "accent": True}, "accent_voice": "american_male_1",
                                              "app_version": "0.2.0"})
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    rep = owner.get("/reports").text
    assert "1:00" in rep, "one hour of talk"
    page = owner.get(f"/reports/person/{uid}").text
    assert "1:00" in page and "0:30 each" in page, "talk time and average call"
    assert "100%" in page and "25%" in page and "50%" in page, "noise 100%, background voices 25%, accent 50% of talk time"
    assert "american_male_1" in page and "Jabra Evolve 20" in page and "eyeBeam.exe" in page and "0.2.0" in page
    csv = owner.get(f"/reports/person/{uid}?export=1").text
    assert csv.splitlines()[0].startswith("start (UTC+05:30),minutes,call app") and len(csv.strip().splitlines()) == 3
    assert owner.get("/reports/person/not-a-person").status_code in (403, 404)


def test_pc_problems_are_kept_with_when_they_were_fixed(setup):
    """A problem in the heartbeat is recorded when it starts and when it goes away (the same kind of problem with a new
    step number is not a new one). The person report lists it as fixed with how long it lasted, Reports counts it,
    the "Now" box and Alerts show the PC as fine straight away, and names link to the person's report."""
    world, agent, owner = setup
    beat = lambda **st: agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.4", **st})
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    beat(state="attention", problem="running, saving CPU (step 1)")
    beat(state="attention", problem="running, saving CPU (step 2)")
    page = owner.get(f"/reports/person/{uid}").text
    assert "PC is struggling" in page and "Still now" in page and "1 still now" in page
    beat(state="ok")
    with SessionLocal() as db:
        kinds = [e.type for e in db.query(AgentEvent).filter(AgentEvent.device_id == agent.dev, AgentEvent.type.like("status.%"))
                 .order_by(AgentEvent.ts)]
    assert kinds == ["status.problem", "status.cleared"], "one problem (step 1 -> 2 is the same), then fixed"
    assert "Online, no problem" in owner.get(f"/reports/person/{uid}?part=now").text
    page = owner.get(f"/reports/person/{uid}").text
    assert "PC is struggling" in page and ">Fixed<" in page and "after 0 s" in page and "Still now" not in page
    assert "Fixed just" not in page
    rep = owner.get("/reports").text
    assert re.search(rf'/reports/person/{uid}\?days=7#errors"[^>]*><span class="tag warn">1 warning<', rep), "counted on Reports, as a warning"
    assert "1 error" not in rep, "a yellow problem is not an error"
    csv = owner.get(f"/reports/person/{uid}?export=3").text.splitlines()
    assert csv[0].startswith("start (UTC+05:30),level,what") and "PC is struggling" in csv[1] and ",warning," in csv[1]
    # A PC cannot send these event types itself.
    agent.call("POST", "/v2/agent/events", {"events": [{"id": "fake1", "seq": 1, "type": "status.problem", "ts": 1, "body": {}}]})
    with SessionLocal() as db:
        assert db.get(AgentEvent, "fake1").type.startswith("other.")
    for p in ("/live", "/updates", "/logs"):
        assert f"/reports/person/{uid}" in owner.get(p).text, p


def test_person_report_daily_weekly_monthly(setup):
    import time as _t
    world, agent, owner = setup
    now = int(_t.time() * 1000)
    day = 86_400_000
    ev = lambda i, ts, secs: {"id": f"c{i}", "seq": i, "type": "call.summary", "ts": ts, "body": {"call_id": f"k{i}", "duration_s": secs,
                                                                                                "features_pct": {"nc": 100}}}
    err = {"id": "e1", "seq": 9, "type": "error", "ts": now - 40 * day, "body": {"kind": "crash", "message": "boom"}}
    agent.call("POST", "/v2/agent/events", {"events": [ev(1, now - 1000, 600), ev(2, now - 40 * day, 1200), ev(3, now - 41 * day, 600), err]})
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    daily = owner.get(f"/reports/person/{uid}?days=90").text
    assert "Daily report" in daily and daily.count("<td><b>") == 3, "three days with activity"
    monthly = owner.get(f"/reports/person/{uid}?days=365&by=month").text
    assert "Monthly report" in monthly and "ClearSpeak crashed" in monthly and "One-time event" in monthly
    weekly = owner.get(f"/reports/person/{uid}?days=90&by=week").text
    assert "Weekly report" in weekly and "Week of " in weekly
    csv = owner.get(f"/reports/person/{uid}?days=365&by=month&export=2")
    rows = csv.text.strip().splitlines()
    assert rows[0].startswith("month,calls,talk minutes") and "monthly" in csv.headers["content-disposition"]
    assert sum(int(r.split(",")[1]) for r in rows[1:]) == 3 and sum(int(r.split(",")[8]) for r in rows[1:]) == 1
    assert "ClearSpeak crashed" not in owner.get(f"/reports/person/{uid}?days=30").text, "older than the period"


def test_person_history_lists_everything_that_happened(setup):
    """The History section: calls, checks, hearing dose, start/stop, errors, problems started and fixed, version updates,
    failed updates, the PC connecting, and (owner only, as the audit log) what admins did, newest first, with filters,
    "show more" and a CSV."""
    import time as _t
    world, agent, owner = setup
    now = int(_t.time() * 1000)
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "0.3.3"})
    agent.call("POST", "/v2/agent/events", {"events": [
        {"id": "h1", "seq": 1, "type": "error", "ts": now - 50_000, "body": {"kind": "engine.start", "message": "ClearSpeak 0.3.3 started"}},
        {"id": "h2", "seq": 2, "type": "preshift", "ts": now - 40_000, "body": {"verdict": "good", "speech_db": -20, "accent_ready": True}},
        {"id": "h3", "seq": 3, "type": "call.summary", "ts": now - 30_000, "body": {"call_id": "k1", "duration_s": 272, "apps": ["eyeBeam.exe"],
                                                                                  "features_pct": {"nc": 100, "bvc": 0, "accent": 50}}},
        {"id": "h4", "seq": 4, "type": "exposure", "ts": now - 20_000, "body": {"dose_pct": 85, "listen_minutes": 240, "shocks_blocked": 2}},
        {"id": "h5", "seq": 5, "type": "inventory", "ts": now - 60_000, "body": {"hostname": "DESK-7", "windows_user": "ACME\ravi",
                                                                               "app_version": "0.3.3"}}]})
    agent.call("POST", "/v2/agent/heartbeat", {"state": "attention", "problem": "pre-shift check not done", "app_version": "0.3.3"})
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "0.3.4"})
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "0.3.4", "update": {"state": "failed", "version": "0.3.5",
                                                                                                "error": "disk full"}})
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "0.3.4", "update": {"state": "failed", "version": "0.3.5",
                                                                                                "error": "disk full"}})
    owner.post(f"/live/{agent.dev}/command", data={"csrf": csrf(owner, "/live"), "type": "message", "text": "Hello Ravi"})
    page = owner.get(f"/reports/person/{uid}").text
    hist = page.split('id="history"')[1].split('<div class="card flush">')[0]
    for words in ("ClearSpeak started", "Pre-shift check: Good", "accent ready", "Call, 4:32", "eyeBeam.exe", "accent 50%",
                  "Hearing dose 85%", "2 loud sounds blocked", "DESK-7", "Problem started: Pre-shift check not done", "Fixed: Pre-shift check not done",
                  "ClearSpeak updated to 0.3.4", "was 0.3.3", "Update to 0.3.5 failed", "disk full", "Hello Ravi", "Admin actions"):
        assert words in hist, words
    assert hist.count("Update to 0.3.5 failed") == 1, "a failure is noted once, not at every heartbeat"
    assert hist.index("Fixed: Pre-shift") < hist.index("Problem started: Pre-shift") < hist.index("Call, 4:32"), "newest first"
    only = owner.get(f"/reports/person/{uid}?hk=problems").text.split('id="history"')[1].split('<div class="card flush">')[0]
    assert "Fixed: Pre-shift" in only and "Call, 4:32" not in only and "Hearing dose" not in only
    short = owner.get(f"/reports/person/{uid}?hn=1").text
    assert "Show more" not in short and "Hello Ravi" in short, "at least 50 are shown, and there are fewer here"
    csv = owner.get(f"/reports/person/{uid}?export=4").text.splitlines()
    assert csv[0] == "time (UTC+05:30),kind,level,what,details" and any("Call, 4:32" in r for r in csv)
    sup = add_signin(world, "supervisor")
    with SessionLocal() as db:
        db.get(AdminScope, db.query(AdminUser).filter(AdminUser.email == "supervisor@example.com").one().id).team_ids = []
        db.commit()
    r = sup.get(f"/reports/person/{uid}")
    if r.status_code == 200:
        assert "Hello Ravi" not in r.text and "Admin actions" not in r.text, "the audit log is the owner's"


def test_speaker_side_is_shown_from_the_pc(setup):
    """ClearSpeak 0.3.5 sends the speaker side: live (call audio on, its source, each caller-side feature) and per call
    (share of the call each was on). Live, the person report, its CSV and History show it; older PCs say what they need."""
    import time as _t
    world, agent, owner = setup
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "0.3.4"})
    assert "Needs ClearSpeak 0.3.5" in owner.get(f"/reports/person/{uid}?part=now").text
    agent.call("POST", "/v2/agent/heartbeat", {"state": "in_call", "in_call": True, "app_version": "0.3.5", "speaker": {
        "on": True, "source": "ClearSpeak Speaker", "nc": True, "bvc": True, "bvc_model": "Hush", "studio": False, "echo": True, "shock": True}})
    live = owner.get(f"/live?pc={agent.dev}").text
    assert "Call audio" in live and "ClearSpeak Speaker" in live and "Caller background voices (Hush)" in live
    now = owner.get(f"/reports/person/{uid}?part=now").text
    assert "Call audio on (ClearSpeak Speaker)" in now and "Caller noise removal, Caller background voices, Echo removal, Loud-sound protection" in now
    ts = int(_t.time() * 1000)
    agent.call("POST", "/v2/agent/events", {"events": [
        {"id": "s1", "seq": 1, "type": "call.summary", "ts": ts - 5000, "body": {"call_id": "k1", "duration_s": 600, "features_pct": {
            "nc": 100, "call_audio": 100, "spk_nc": 100, "spk_bvc": 50, "spk_studio": 0, "echo": 100, "shock": 100}}},
        {"id": "s2", "seq": 2, "type": "call.summary", "ts": ts - 4000, "body": {"call_id": "k2", "duration_s": 600, "features_pct": {"nc": 100}}}]})
    page = owner.get(f"/reports/person/{uid}").text
    assert "Speaker side (what" in page and "Caller background voices 50%" in page.replace("<br>", " ")
    feats = page.split("Speaker side (what")[1].split('id="periods"')[0]
    assert ">50%<" in feats and ">100%<" in feats, "only the 0.3.5 call counts for the speaker side"
    csv = owner.get(f"/reports/person/{uid}?export=1").text.splitlines()
    assert csv[0].endswith("call audio (caller sound cleaned) %,caller noise removal %,caller background voices %,caller studio voice %,"
                           "echo removal %,loud-sound protection %")
    assert any(r.endswith(",100,100,50,0,100,100") for r in csv) and any(r.endswith(",,,,,,") for r in csv)
    hist = page.split('id="history"')[1]
    assert "caller side: call audio (caller sound cleaned) 100%, caller noise removal 100%, caller background voices 50%" in hist


def test_supervisor_sees_only_own_teams_and_no_license_pages(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        t1, t2 = Team(org_id=world["org_a"], name="Day"), Team(org_id=world["org_a"], name="Night")
        db.add_all([t1, t2])
        db.flush()
        db.add(UserTeam(user_id=db.get(Device, agent.dev).user_id, team_id=t1.id))
        db.commit()
        day, night = t1.id, t2.id
    agent.call("POST", "/v2/agent/heartbeat", {"in_call": True, "app_version": "1.4.0"})
    sup_night = add_signin(world, "supervisor", teams=[night])
    assert "No PCs yet" in sup_night.get("/live").text
    for path in ("/users", "/licenses", "/activate", "/teams", "/policies", "/logs"):
        assert sup_night.get(path, follow_redirects=False).status_code in (303, 403), path
    assert sup_night.post("/v1/users", json={"name": "x"}).status_code == 403
    with SessionLocal() as db:
        sc = db.query(AdminScope).join(AdminUser, AdminUser.id == AdminScope.admin_id).filter(AdminUser.role == "supervisor").one()
        sc.team_ids = [day]
        db.commit()
    assert "In a call" in sup_night.get("/live").text
    r = sup_night.post(f"/live/{agent.dev}/listen", data={"csrf": csrf(sup_night, "/live")}, follow_redirects=False)
    assert "right to listen" in r.headers["location"].replace("%20", " ")


def test_auditor_reads_logs_but_cannot_act(setup):
    world, agent, owner = setup
    aud = add_signin(world, "auditor")
    assert aud.get("/logs").status_code == 200 and aud.get("/reports").status_code == 200
    assert aud.get("/live", follow_redirects=False).status_code in (303, 403)
    assert aud.get("/downloads", follow_redirects=False).status_code in (303, 403)
    assert "Issue license" not in aud.get("/logs").text


def test_retention_keeps_held_recordings(setup, tmp_path):
    from datetime import datetime, timedelta, timezone

    from licsrv.agent2 import worker

    world, agent, owner = setup
    old = datetime.now(timezone.utc) - timedelta(days=400)
    keep, gone = tmp_path / "keep.wav", tmp_path / "gone.wav"
    keep.write_bytes(b"x")
    gone.write_bytes(b"x")
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        for name, path, hold in (("keep", keep, True), ("gone", gone, False)):
            db.add(AgentFile(org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, kind="recording", call_id=name, path=str(path),
                             complete=True, legal_hold=hold, created_at=old))
        db.commit()
        out = worker.sweep(db)
    assert out["files"] == 1 and keep.exists() and not gone.exists()


def test_recording_page_shows_its_call_summary(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        pol.save(db, dev.org_id, "org", dev.org_id, {"settings": {"recording": "always"}}, None)
        db.commit()
    blob = b"RIFF" + bytes(500)
    sha = hashlib.sha256(blob).hexdigest()
    agent.call("POST", f"/v2/agent/recordings?call_id=same-1&part=0&parts=1&sha256={sha}&start=1796000000000&duration_s=30", blob,
               content_type="application/octet-stream")
    agent.call("POST", "/v2/agent/events", {"events": [{"id": "s1", "seq": 1, "type": "call.summary", "ts": 1796000030000,
                                                        "body": {"call_id": "same-1", "apps": ["Teams.exe"], "features_pct": {"nc": 100}}}]})
    with SessionLocal() as db:
        rid = db.query(AgentFile).filter(AgentFile.call_id == "same-1").one().id
    page = owner.get(f"/recordings/{rid}").text
    assert "About this call" in page and "Teams.exe" in page and "100%" in page

"""Fixes from the review of the admin web pages: days in the site's time zone, the Logs and History caps said aloud,
errors and warnings counted apart, "-" where there is no data, event types in words, one audit line per download,
team removal cleaning up, recordings that never finished uploading, short calls, small-base % changes, audit wording."""

import time
from datetime import datetime, timedelta

from conftest import IST
from licsrv.agent2 import history, web as a2web
from licsrv.agent2.models import AdminScope, AgentEvent, AgentFile, EnrollToken, Team, UserTeam
from licsrv.db import SessionLocal
from licsrv.models import AdminUser, AuditLog, Device
from licsrv.ui2 import auditlog
from test_agent2_web import add_signin, csrf, setup  # noqa: F401  (setup is a fixture)


def add_events(agent_dev, *evs):
    """Events straight into the database: (id, type, ts ms, body)."""
    with SessionLocal() as db:
        d = db.get(Device, agent_dev)
        for i, (eid, typ, ts, body) in enumerate(evs):
            db.add(AgentEvent(id=eid, org_id=d.org_id, device_id=d.id, user_id=d.user_id, seq=i + 1, type=typ, ts=ts, body=body))
        db.commit()
        return d.user_id


def ist_ms(day, hour, minute=0):
    return int(datetime(day.year, day.month, day.day, hour, minute, tzinfo=IST).timestamp() * 1000)


def test_days_are_cut_at_midnight_in_the_site_time_zone(setup):
    """A call at 00:30 IST is 19:00 UTC the day before: it belongs to today (IST) on Reports, the person report and in
    History, and the Logs From/To dates are IST days."""
    world, agent, owner = setup
    today = datetime.now(IST).date()
    ts = min(ist_ms(today, 0, 30), int(time.time() * 1000) - 1000)
    uid = add_events(agent.dev, ("c1", "call.summary", ts, {"call_id": "after-midnight-call", "duration_s": 600}),
                     ("c0", "call.summary", ist_ms(today, 0, 0) - 60_000, {"call_id": "before-midnight-call", "duration_s": 600}))
    rep = owner.get("/reports?days=1").text
    assert f'<td>{today.isoformat()}</td><td class="num">1</td>' in rep, "today (IST) holds the 00:30 call only"
    assert "days in UTC+05:30" in rep and ">Today<" in rep
    page = owner.get(f"/reports/person/{uid}?days=1").text
    assert "Days in UTC+05:30" in page and datetime(today.year, today.month, today.day).strftime("%a %d %b %Y") in page
    assert page.count("<td><b>") == 1, "one day row: yesterday's 23:59 call is not in 'Today'"
    hist = page.split('id="history"')[1]
    assert datetime(today.year, today.month, today.day).strftime("%A %d %B %Y") in hist and "00:30" in hist
    logs = owner.get(f"/logs?since={today.isoformat()}&until={today.isoformat()}").text
    assert "after-midnight-call" in logs and "before-midnight-call" not in logs, "From/To are whole IST days"
    two = owner.get(f"/reports/person/{uid}?days=2").text
    assert two.count("<td><b>") == 2


def test_reports_chart_has_whole_days_and_marks_today(setup):
    world, agent, owner = setup
    add_events(agent.dev, ("c1", "call.summary", int(time.time() * 1000) - 1000, {"duration_s": 60}))
    page = owner.get("/reports?days=7").text
    bars = page.split('<div class="bars')[1].split('<div class="card flush">')[0]
    assert bars.count('<div class="b') == 7, "7 days = 7 bars (no partial day in front)"
    assert bars.count('class="b part"') == 1 and "(so far)" in bars, "today is marked as not over"


def test_logs_page_says_when_it_shows_only_the_newest_and_the_csv_has_all(setup, monkeypatch):
    world, agent, owner = setup
    monkeypatch.setattr(a2web, "LOG_EVENTS_SHOWN", 3)
    now = int(time.time() * 1000)
    add_events(agent.dev, *[(f"p{i}", "perf", now - i * 1000, {"cpu": i}) for i in range(5)])
    page = owner.get("/logs").text
    assert "Showing the newest 3 of 5" in page and "export the CSV" in page
    rows = owner.get("/logs?export=1").text.strip().splitlines()
    assert len(rows) == 6, "header + all 5 events, not the 3 shown"


def test_logs_name_error_events_and_filter_server_types(setup):
    world, agent, owner = setup
    now = int(time.time() * 1000)
    add_events(agent.dev, ("e1", "error", now - 2000, {"kind": "engine.start", "message": "ClearSpeak 0.3.3 started"}),
               ("e2", "error", now - 1000, {"kind": "crash", "message": "boom"}),
               ("e3", "status.problem", now - 500, {"state": "attention", "problem": "running, saving CPU (step 1)"}))
    page = owner.get("/logs?type=error").text
    assert "Error: ClearSpeak crashed" in page and "Error: ClearSpeak started" not in page and "ClearSpeak started" in page
    page = owner.get("/logs").text
    assert 'value="status.problem"' in page and 'value="other.*"' in page and "Problem started: PC is struggling" in page
    assert "Problem started" in owner.get("/logs?type=status.problem").text


def test_history_says_when_it_is_cut(setup, monkeypatch):
    world, agent, owner = setup
    monkeypatch.setattr(history, "MAX_ROWS", 3)
    now = int(time.time() * 1000)
    uid = add_events(agent.dev, *[(f"c{i}", "call.summary", now - i * 60_000, {"duration_s": 60}) for i in range(5)])
    page = owner.get(f"/reports/person/{uid}").text
    assert "Not complete" in page and "only the newest 3" in page
    add_events(agent.dev)
    with SessionLocal() as db:
        db.query(AgentEvent).filter(AgentEvent.id.in_(["c3", "c4"])).delete(synchronize_session=False)
        db.commit()
    assert "Not complete" not in owner.get(f"/reports/person/{uid}").text


def test_no_data_shows_a_dash_not_zero_and_preshift_says_no_check_run(setup):
    world, agent, owner = setup
    now = int(time.time() * 1000)
    uid = add_events(agent.dev, ("c1", "call.summary", now - 1000, {"duration_s": 600, "features_pct": {
        "nc": 100, "call_audio": 100, "spk_nc": 100, "spk_bvc": 0, "spk_studio": 0, "echo": 0, "shock": 0}}))
    rep = owner.get("/reports").text
    row = rep.split('id="rep-rows"')[1].split("</tr>")[0]
    assert "No check run" in row and 'data-l="Hearing dose"><span class="muted">-</span>' in row, "no exposure event: '-', not 0%"
    page = owner.get(f"/reports/person/{uid}").text  # the Cloud portal keeps the features card here (Technical is on-prem only)
    assert "<em>Pre-shift checks</em> no check run" in page and "<em>Highest hearing dose</em> none sent by the PC" in page
    assert "Pre-shift checks passed: -" not in page
    feats = page.split("Speaker side (what")[1].split('id="periods"')[0]
    assert "Caller studio voice" not in feats.split("Not used")[0] and "Not used in this period: Caller background voices, Caller studio voice" in feats
    csv = owner.get("/reports?export=1").text.splitlines()[1].split(",")
    assert csv[6] == "" and csv[7] == "", "pre-shift and dose cells empty in the CSV"


def test_feature_off_by_the_rules_says_so(setup):
    from licsrv.agent2 import policy as pol
    world, agent, owner = setup
    now = int(time.time() * 1000)
    uid = add_events(agent.dev, ("c1", "call.summary", now - 1000, {"duration_s": 600, "features_pct": {"nc": 100, "accent": 0}}))
    with SessionLocal() as db:
        pol.save(db, world["org_a"], "org", world["org_a"], {"features": {"accent": {"mode": "off"}}}, None)
        db.commit()
    page = owner.get(f"/reports/person/{uid}").text.split("Features during calls")[1].split("Speaker side")[0]
    assert "Off by the rules" in page and "Accent</span><b>0%" not in page


def test_reports_count_errors_and_warnings_apart(setup):
    world, agent, owner = setup
    now = int(time.time() * 1000)
    uid = add_events(agent.dev, ("e1", "error", now - 3000, {"kind": "crash", "message": "boom"}),
                     ("e2", "status.problem", now - 2000, {"state": "attention", "problem": "pre-shift check not done"}),
                     ("e3", "status.problem", now - 1000, {"state": "attention", "problem": "running, saving CPU"}))
    page = owner.get(f"/reports/person/{uid}").text  # the Reports table has no Errors column (client feedback): counted here
    assert "1 error, 2 warnings" in page
    head, row = owner.get("/reports?export=1").text.splitlines()[:2]
    assert head.split(",")[8:10] == ["errors", "warnings"] and row.split(",")[8:10] == ["1", "2"]


def test_short_calls_are_left_out_unless_asked_for(setup):
    world, agent, owner = setup
    now = int(time.time() * 1000)
    uid = add_events(agent.dev, ("c1", "call.summary", now - 3000, {"call_id": "k1", "duration_s": 600}),
                     ("c2", "call.summary", now - 2000, {"call_id": "k2", "duration_s": 4}),
                     ("c3", "call.summary", now - 1000, {"call_id": "k3", "duration_s": 14.9}))
    rep = owner.get("/reports").text
    assert "2 calls under 15 s (misdials) left out" in rep and "Show short calls" in rep
    assert '<td data-l="Calls" class="num">1</td>' in rep and "avg 10:00 a call" in rep
    every = owner.get("/reports?short=1").text
    assert '<td data-l="Calls" class="num">3</td>' in every and "Leave them out" in every
    page = owner.get(f"/reports/person/{uid}").text
    assert "2 under 15 s left out" in page and "0:10 each on average" in page
    csv = owner.get(f"/reports/person/{uid}?export=1").text.strip().splitlines()
    assert len(csv) == 2, "the calls CSV has the real call only"
    assert len(owner.get(f"/reports/person/{uid}?export=1&short=1").text.strip().splitlines()) == 4


def test_change_is_hidden_on_a_tiny_base():
    assert a2web.change_pct(30, 2) is None and a2web.change_pct(30, 4) is None
    assert a2web.change_pct(6, 5) == 20 and a2web.change_pct(0, 10) == -100


def test_one_audit_line_per_log_download_with_the_file_name(setup, tmp_path):
    world, agent, owner = setup
    path = tmp_path / "x.gz"
    path.write_bytes(b"\x1f\x8b" + bytes(100))
    with SessionLocal() as db:
        d = db.get(Device, agent.dev)
        f = AgentFile(org_id=d.org_id, device_id=d.id, user_id=d.user_id, kind="log", name="engine.log", day="2026-12-10", path=str(path),
                      size=102, complete=True)
        db.add(f)
        db.commit()
        fid = f.id
    assert owner.get(f"/logs/files/{fid}").status_code == 200
    owner.head(f"/logs/files/{fid}")
    owner.get(f"/logs/files/{fid}", headers={"Range": "bytes=50-"})
    with SessionLocal() as db:
        rows = db.query(AuditLog).filter(AuditLog.action == "log_download").all()
        assert len(rows) == 1 and rows[0].detail["file"] == "2026-12-10 engine.log"
        text = auditlog.describe(db, rows)[0]
    assert text["verb"] == "downloaded a PC log of" and text["detail"] == "file: 2026-12-10 engine.log"


def test_removing_a_team_frees_its_installer_settings_and_supervisors(setup):
    world, agent, owner = setup
    owner.post("/teams", data={"csrf": csrf(owner, "/teams"), "name": "Night"})
    with SessionLocal() as db:
        team = db.query(Team).one()
        tok = db.query(EnrollToken).first()
        tok.team_id = team.id
        db.commit()
        tid = team.id
    add_signin(world, "supervisor", teams=[tid])
    r = owner.post(f"/teams/{tid}/delete", data={"csrf": csrf(owner, "/teams")}, follow_redirects=False)
    assert "installer+setting" in r.headers["location"] or "installer%20setting" in r.headers["location"]
    with SessionLocal() as db:
        assert db.query(EnrollToken).filter(EnrollToken.team_id == tid).count() == 0
        sup = db.query(AdminUser).filter(AdminUser.email == "supervisor@example.com").one()
        assert tid not in db.get(AdminScope, sup.id).team_ids
        row = db.query(AuditLog).filter(AuditLog.action == "team_delete").one()
        x = auditlog.describe(db, [row])[0]
    assert x["target"] == "Night"


def test_deleting_a_recording_that_never_finished_uploading(setup):
    from licsrv.agent2 import api
    world, agent, owner = setup
    with SessionLocal() as db:
        d = db.get(Device, agent.dev)
        f = AgentFile(org_id=d.org_id, device_id=d.id, user_id=d.user_id, kind="recording", call_id="c9", name="c9.wav", fmt="wav", path="",
                      complete=False, parts_total=3, parts=[0])
        db.add(f)
        db.commit()
        fid = f.id
    parts = api.data_dir() / "parts" / fid
    parts.mkdir(parents=True)
    (parts / "00000").write_bytes(b"x")
    r = owner.post(f"/recordings/{fid}/delete", data={"csrf": csrf(owner, "/teams")}, follow_redirects=False)
    assert r.status_code == 303 and "deleted" in r.headers["location"].lower()
    with SessionLocal() as db:
        assert db.get(AgentFile, fid) is None
    assert not parts.exists() and api.data_dir().exists()


def test_audit_log_says_call_actions_in_plain_words(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        admin = db.query(AdminUser).filter(AdminUser.email == "a@example.com").one()
        rows = [AuditLog(admin_id=admin.id, org_id=world["org_a"], action="server_fill_form", target_type="device", target_id=agent.dev,
                         detail={"call_id": "abc-123", "asked": 0}, ip=""),
                AuditLog(admin_id=admin.id, org_id=world["org_a"], action="command_fill_form", target_type="device", target_id=agent.dev,
                         detail={"call_id": "abc-123", "asked": 3}, ip=""),
                AuditLog(admin_id=admin.id, org_id=world["org_a"], action="calls_export", target_type="calls", target_id="",
                         detail={"rows": 12, "q": ""}, ip="")]
        db.add_all(rows)
        db.commit()
        out = auditlog.describe(db, rows)
        calls_only = {r.action for r in db.query(AuditLog).filter(auditlog.kind_filter("calls"))}
        rules = {r.action for r in db.query(AuditLog).filter(auditlog.kind_filter("rules"))}
        server = {r.action for r in db.query(AuditLog).filter(auditlog.kind_filter("server"))}
    assert out[0]["verb"] == "filled the call form on this server for a call of" and out[0]["detail"] == ""
    assert "asked: 0" not in out[0]["detail"] and "abc-123" not in out[0]["detail"]
    assert out[1]["detail"] == "3 questions" and out[2]["verb"] == "exported the call list" and out[2]["detail"] == "12 calls"
    assert calls_only == {"server_fill_form", "command_fill_form", "calls_export"}
    assert "command_fill_form" not in rules and "server_fill_form" not in server
    assert "Calls" in [v[0] for v in auditlog.KINDS.values()]


# ---- second batch: banners, disk, seats, short calls on the Calls list and Overview, same names, wording -------------
from datetime import timezone  # noqa: E402

from licsrv import service  # noqa: E402
from licsrv.models import CloudLink, License, Org, User  # noqa: E402
from licsrv.ui2 import common, overview  # noqa: E402
from test_ui2_overview import admin_row, seed, srv  # noqa: E402,F401  (srv is a fixture)
from test_agent2_web import web  # noqa: E402


def test_ends_in_never_says_zero_days():
    now = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)  # 11:30 IST
    assert common.ends_in(now + timedelta(hours=5), now) in ("today, in 5 hours", "in 5 hours")
    assert common.ends_in(now + timedelta(hours=23), now) == "in 23 hours"
    assert common.ends_in(now + timedelta(minutes=20), now) == "within the hour"
    assert common.ends_in(now + timedelta(days=1, hours=2), now) == "in 1 day"
    assert common.ends_in(now + timedelta(days=9), now) == "in 9 days" and common.ends_in(now - timedelta(hours=1), now) == "already"


def test_subscription_banner_says_hours_not_zero_days(world):
    with SessionLocal() as db:
        db.get(Org, world["org_a"]).paid_until = datetime.now(timezone.utc) + timedelta(hours=6)
        db.commit()
    page = web(world, "a@example.com").get("/reports").text
    assert "The subscription ends <b>" in page and "in 0 days" not in page and "hours</b>" in page


def test_banner_warns_when_the_cloud_check_in_fails(srv):
    owner = web(srv, "a@example.com")
    assert "check-in with ClearSpeak Cloud is failing" not in owner.get("/reports").text
    with SessionLocal() as db:
        ln = db.get(CloudLink, 1)
        ln.last_error = "Could not reach the Cloud: timed out"
        ln.cert_exp = datetime.now(timezone.utc) + timedelta(days=3, hours=1)
        db.commit()
    page = owner.get("/reports").text
    assert "The check-in with ClearSpeak Cloud is failing." in page and "timed out" in page and "until its certificate ends in 3 days" in page
    with SessionLocal() as db:
        db.get(CloudLink, 1).last_error = ""
        db.commit()
    page = owner.get("/reports").text
    assert "is failing" not in page and "This server's certificate ends in 3 days." in page


def test_overview_disk_bar_is_how_full_the_disk_is(srv, monkeypatch):
    from collections import namedtuple
    Usage = namedtuple("Usage", "total used free")
    monkeypatch.setattr(overview.shutil, "disk_usage", lambda p: Usage(100 * 2**30, 97 * 2**30, 3 * 2**30))
    db, owner = admin_row("a@example.com")
    try:
        disk = overview.build(db, owner)["server"]["disk"]
    finally:
        db.close()
    assert disk["pct"] == 97 and disk["level"] == "bad" and disk["ours"] == 0
    page = web(srv, "a@example.com").get("/").text
    assert "Disk 97% full" in page and 'class="pbar bad"' in page and "ClearSpeak uses" in page
    assert "every 12 h" in page.lower() and "daily check-in" not in page.lower()


def test_seats_count_only_licences_still_in_date_and_reissue_replaces(world):
    from test_agent2_web import web as login
    with SessionLocal() as db:
        owner = db.query(AdminUser).filter(AdminUser.email == "a@example.com").one()
        u = User(org_id=world["org_a"], name="Test Person")
        db.add(u)
        db.flush()
        now = datetime.now(timezone.utc)
        for i, end in enumerate((now - timedelta(days=2), now + timedelta(days=30))):
            db.add(License(org_id=world["org_a"], user_id=u.id, device_code=f"OLD{i}", devices=[], features=["nc"], expires_at=end,
                           issued_by=owner.id, token="x"))
        db.commit()
        assert service.seats_used(db, world["org_a"]) == 1, "the ended licence frees its seat"
        uid = u.id
    from test_agent2 import CODE
    c = login(world, "a@example.com")
    for _ in range(2):
        r = c.post("/licenses/new", data={"csrf": csrf(c, "/licenses/new"), "user_id": uid, "device_code": CODE, "days": 30, "features": ["nc"]})
        assert r.status_code == 200 and "License issued" in r.text
    with SessionLocal() as db:
        mine = db.query(License).filter(License.user_id == uid, License.device_code != "OLD0", License.device_code != "OLD1").all()
        assert sorted(x.status for x in mine) == ["active", "replaced"], "a second licence for the same PC replaces the first"
        assert service.seats_used(db, world["org_a"]) == 2


def test_onprem_never_points_to_a_billing_page(srv):
    with SessionLocal() as db:
        db.get(Org, srv["org_a"]).paid_until = datetime.now(timezone.utc) - timedelta(days=1)
        db.commit()
        org = db.get(Org, srv["org_a"])
        try:
            service.check_can_issue(db, org, ["nc"], 30)
        except Exception as e:  # noqa: BLE001
            text = str(getattr(e, "detail", e))
    assert "Billing" not in text and "Plan and licence" in text


def test_calls_list_and_overview_leave_out_short_calls(srv):
    p = seed(srv)
    ms = int(time.time() * 1000) - 500
    with SessionLocal() as db:
        a = p["asha"]
        db.add(AgentEvent(id="short1", org_id=srv["org_a"], device_id=a["dev"], user_id=a["uid"], type="call.summary", ts=ms,
                          body={"call_id": "misdial", "duration_s": 3}))
        db.commit()
    db, owner = admin_row("a@example.com")
    try:
        assert overview.build(db, owner)["calls_today"] == 3, "the 3 s misdial is not a call"
    finally:
        db.close()
    c = web(srv, "a@example.com")
    page = c.get("/calls").text
    assert "1 call under 15 s (misdials) hidden" in page and "Show short calls" in page and "3 calls" in page
    every = c.get("/calls?short=1").text
    assert "4 calls" in every and "Hide calls under 15 s" in every


def test_calls_dates_are_site_days_and_csv_in_site_time(srv):
    p = seed(srv)
    today = datetime.now(IST).date()
    c = web(srv, "a@example.com")
    with SessionLocal() as db:
        a = p["asha"]
        db.add(AgentEvent(id="early", org_id=srv["org_a"], device_id=a["dev"], user_id=a["uid"], type="call.summary",
                          ts=min(ist_ms(today, 0, 20), int(time.time() * 1000) - 2000), body={"call_id": "early", "duration_s": 60, "apps": ["Early.exe"]}))
        db.commit()
    page = c.get(f"/calls?since={today.isoformat()}&until={today.isoformat()}").text
    assert "Early.exe" in page
    yesterday = (today - timedelta(days=1)).isoformat()
    assert "Early.exe" not in c.get(f"/calls?since={yesterday}&until={yesterday}").text
    assert c.get("/calls?export=1").text.startswith("start (UTC+05:30),agent")


def test_adding_a_person_with_a_name_in_use_warns(world):
    c = web(world, "a@example.com")
    c.post("/users", data={"csrf": csrf(c, "/users"), "name": "Sam Tester"})
    r = c.post("/users", data={"csrf": csrf(c, "/users"), "name": "sam tester "})
    assert "Another person is already called sam tester" in r.text and "sam tester added" in r.text
    with SessionLocal() as db:
        assert db.query(User).filter(User.name.ilike("sam tester")).count() == 2, "still added"
    r = c.post("/users", data={"csrf": csrf(c, "/users"), "name": "Unique Name"})
    assert "already called" not in r.text

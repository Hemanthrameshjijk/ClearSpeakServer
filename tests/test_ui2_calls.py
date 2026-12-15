"""Admin Server Calls pages (list and one call) and the Reports page in the new layout: calls built from what the PCs
sent (summary, recording, masked transcript), filters and search, Supervisors only their teams, Auditors read-only,
calls without a recording or transcript shown as such, and the old /recordings links still landing on the call."""

import io
import re
import time
from datetime import datetime, timezone

import pytest

from licsrv import keys, service
from licsrv.agent2 import policy as pol
from licsrv.agent2.models import AgentEvent, AgentFile, Team, Transcript, UserTeam
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import AdminUser, AuditLog, Device, License, User
from licsrv.onprem import link
from licsrv.ui2 import calls as ui2_calls
from test_agent2_web import add_signin, csrf, web
from test_onprem import activate, make_onprem, server_code

BLOB = b"RIFF....WAVE" + bytes(2000)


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


def seed(world, tmp_path):
    """Billing team: Priya (call 1: audio + transcript + summary + quality; call 2: summary only).
    Support team: Ravi (call 3: transcript only, no summary; call 4: recording still arriving)."""
    now = int(time.time() * 1000)
    out = {}
    with SessionLocal() as db:
        org = world["org_a"]
        owner = db.query(AdminUser).filter(AdminUser.org_id == org, AdminUser.role == "owner").one()
        billing, support = Team(org_id=org, name="Billing inbound"), Team(org_id=org, name="Tech support")
        db.add_all([billing, support])
        db.flush()
        out["billing"], out["support"] = billing.id, support.id
        for i, (name, team) in enumerate((("Priya S", billing.id), ("Ravi K", support.id))):
            u = User(org_id=org, name=name)
            db.add(u)
            db.flush()
            db.add(UserTeam(user_id=u.id, team_id=team))
            lic = License(org_id=org, user_id=u.id, device_code=f"CODE{i}", devices=[], features=["nc"],
                          expires_at=datetime(2099, 1, 1, tzinfo=timezone.utc), issued_by=owner.id, token="x")
            db.add(lic)
            db.flush()
            d = Device(org_id=org, user_id=u.id, license_id=lic.id, device_code=f"PCCODE{i:05d}", pubkey=f"k{i}")
            db.add(d)
            db.flush()
            out[name.split()[0].lower()] = {"uid": u.id, "dev": d.id}
        p, r = out["priya"], out["ravi"]
        wav = tmp_path / "c1.wav"
        wav.write_bytes(BLOB)
        db.add(AgentEvent(id="s1", org_id=org, device_id=p["dev"], user_id=p["uid"], type="call.summary", ts=now - 60_000,
                          body={"call_id": "call-1", "duration_s": 287, "apps": ["eyeBeam.exe"], "accent_voice": "American · Male 1",
                                "features_pct": {"nc": 100, "bvc": 100, "accent": 94}, "mic": "Jabra Evolve 20"}))
        db.add(AgentEvent(id="q1", org_id=org, device_id=p["dev"], user_id=p["uid"], type="call.quality", ts=now - 60_000,
                          body={"call_id": "call-1", "latency_p95_ms": 512, "dropouts": 0}))
        rec = AgentFile(org_id=org, device_id=p["dev"], user_id=p["uid"], kind="recording", call_id="call-1", fmt="wav", path=str(wav),
                        size=len(BLOB), complete=True, start_ms=now - 347_000, duration_s=287, name="call-1.wav")
        db.add(rec)
        db.add(Transcript(org_id=org, device_id=p["dev"], user_id=p["uid"], call_id="call-1", segments=[
            {"speaker": "agent", "start_ms": 3000, "end_ms": 6000, "text": "Good morning, how may I help you?"},
            {"speaker": "caller", "start_ms": 9000, "end_ms": 12000, "text": "I was charged twice on my October bill."},
            {"speaker": "agent", "start_ms": 21000, "end_ms": 25000, "text": "Can you confirm the card ending [masked]?"},
            {"speaker": "agent", "start_ms": 72000, "end_ms": 76000, "text": "I have raised a refund for the duplicate charge just now."}],
            text="Good morning, how may I help you? I was charged twice on my October bill. Can you confirm the card ending [masked]? "
                 "I have raised a refund for the duplicate charge just now."))
        db.add(AgentEvent(id="s2", org_id=org, device_id=p["dev"], user_id=p["uid"], type="call.summary", ts=now - 7_200_000,
                          body={"call_id": "call-2", "duration_s": 45, "apps": ["Teams.exe"], "features_pct": {"nc": 100}}))
        db.add(Transcript(org_id=org, device_id=r["dev"], user_id=r["uid"], call_id="call-3", segments=[
            {"speaker": "agent", "start_ms": 0, "end_ms": 4000, "text": "The duplicate charge was reversed this morning."}],
            text="The duplicate charge was reversed this morning."))
        db.add(AgentFile(org_id=org, device_id=r["dev"], user_id=r["uid"], kind="recording", call_id="call-4", fmt="wav", parts_total=3,
                         parts=[0], complete=False, start_ms=now - 600_000, duration_s=650))
        db.commit()
        out["rec"] = rec.id
    return out


def key(p, call_id):
    return ui2_calls.call_key(p["dev"], call_id)


def test_calls_list_joins_summary_recording_and_transcript(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    page = owner.get("/calls").text
    assert "4 calls" in page
    assert "Priya S" in page and "Ravi K" in page and "Billing inbound" in page and "Tech support" in page
    assert f"/calls/{key(p['priya'], 'call-1')}" in page and "4:47" in page and "eyeBeam.exe" in page
    assert page.count(">Audio<") == 1 and page.count(">Transcript<") == 2
    assert "Summary only" in page, "call 2 has neither recording nor transcript"
    assert "Audio arriving" in page, "call 4's recording is still coming in"
    assert "Export CSV" in page


def test_calls_filters_and_search(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    found = owner.get("/calls?q=duplicate+charge").text
    assert "2 calls mention" in found and "<mark>duplicate charge</mark>" in found
    assert "Where it was said" in found and "?q=duplicate%20charge" in found
    assert "call-2" not in found and key(p["priya"], "call-2") not in found
    assert "No call mentions" in owner.get("/calls?q=banana").text
    only = owner.get(f"/calls?user={p['ravi']['uid']}").text
    assert "2 calls" in only and "Priya S</b>" not in only
    team = owner.get(f"/calls?team={p['billing']}").text
    assert "2 calls" in team and "Ravi K</b>" not in team
    assert "1 call<" in owner.get("/calls?has=audio").text
    assert "2 calls" in owner.get("/calls?has=transcript").text
    assert "1 call<" in owner.get("/calls?has=none").text
    longer = owner.get("/calls?min_s=300").text
    assert "1 call<" in longer and key(p["ravi"], "call-4") in longer, "only the 10:50 call is over 5 minutes"
    csvtext = owner.get("/calls?export=1&has=audio").text
    lines = csvtext.strip().splitlines()
    assert lines[0].startswith("start (UTC+05:30),agent,team,seconds") and len(lines) == 2 and "Priya S" in lines[1] and "yes" in lines[1]
    with SessionLocal() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "calls_export").count() == 1


def test_call_detail_player_transcript_and_facts(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    page = owner.get(f"/calls/{key(p['priya'], 'call-1')}").text
    assert "Call by Priya S" in page and "4 min 47 s" in page and "Billing inbound" in page and "eyeBeam.exe" in page
    assert f'src="/recordings/{p["rec"]}/audio"' in page and f"/recordings/{p['rec']}/audio?download=1" in page
    assert f"/recordings/{p['rec']}/hold" in page and f"/recordings/{p['rec']}/delete" in page
    assert "I was charged twice" in page and '<span class="mk">masked</span>' in page and "[masked]" not in page
    # Page 2 of the client feedback: the technical "About this call" panel and the Call form are not on the call page; one Download Call button.
    # The technical "About this call" facts are on Technical / PC logs > System quality; the call page keeps Call insights and both downloads.
    for gone in ("About this call", "Added delay", "Audio dropouts", "512 ms", "Jabra Evolve 20", "System quality"):
        assert gone not in page, gone
    for kept in ('class="card cform"', "agent left, caller right"):  # no ask box without this server's model
        assert kept in page, kept
    assert page.count("Download Call") >= 1 and "Protect this call recording from deletion" in page
    # The WAV download is the mixed-down call (both sides, as a phone would play it): the link must carry a real &mix=1
    # (once escaped in the HTML), not a double-escaped &amp;amp;mix=1 that the server would ignore.
    assert f"/recordings/{p['rec']}/audio?download=1&amp;mix=1" in page and "&amp;amp;" not in page
    # ...and the same details are in Logs, under System quality, for this call.
    quality = owner.get("/logs?tab=quality").text
    assert "System quality" in quality and "512 ms" in quality and "Jabra Evolve 20" in quality and "94%" in quality and "American · Male 1" in quality
    assert f"/calls/{key(p['priya'], 'call-1')}" in quality, "each row links to its call"
    assert owner.get(f"/recordings/{p['rec']}/audio").content == BLOB, "the player uses the existing audio route"
    with SessionLocal() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "recording_play").count() == 1


def test_a_call_recorded_in_parts_plays_the_longest_and_lists_the_others(srv, tmp_path):
    p = seed(srv, tmp_path)
    priya = p["priya"]
    long_wav = tmp_path / "c1b.wav"
    long_wav.write_bytes(BLOB * 3)
    with SessionLocal() as db:
        first = db.get(AgentFile, p["rec"])
        more = AgentFile(org_id=first.org_id, device_id=first.device_id, user_id=first.user_id, kind="recording", call_id="call-1",
                         fmt="wav", path=str(long_wav), size=len(BLOB) * 3, complete=True, start_ms=first.start_ms + 90_000,
                         duration_s=900, name="call-1-2.wav")
        db.add(more)
        db.commit()
        more_id = more.id
    owner = web(srv, "a@example.com")
    page = owner.get(f"/calls/{key(priya, 'call-1')}").text
    assert f'id="au" preload="metadata" src="/recordings/{more_id}/audio"' in page, "the longest part plays in the player"
    assert "recorded in 2 parts" in page and f'src="/recordings/{p["rec"]}/audio"' in page
    listing = owner.get("/calls").text
    assert listing.count(f"/calls/{key(priya, 'call-1')}") >= 1 and "call-1-2" not in listing, "still one call in the list"


def test_player_bars_come_from_the_audio_when_there_is_one(srv, tmp_path):
    import struct
    import wave as wavmod
    p = seed(srv, tmp_path)
    path = tmp_path / "real.wav"
    with wavmod.open(str(path), "wb") as w:  # 10 s: agent speaks in the first half, caller in the second
        w.setnchannels(2), w.setsampwidth(2), w.setframerate(1600)
        w.writeframes(b"".join(struct.pack("<hh", 9000 if i < 8000 and i % 2 else -9000 if i < 8000 else 0,
                                           9000 if i >= 8000 and i % 2 else -9000 if i >= 8000 else 0) for i in range(16000)))
    with SessionLocal() as db:
        f = db.get(AgentFile, p["rec"])
        f.path, f.size = str(path), path.stat().st_size
        db.commit()
        bars = ui2_calls.audio_wave(f)
    assert len(bars) == ui2_calls.BARS
    assert bars[10]["who"] == "agent" and bars[-10]["who"] == "caller" and bars[10]["h"] > 80
    owner = web(srv, "a@example.com")
    assert 'class="caller"' in owner.get(f"/calls/{key(p['priya'], 'call-1')}").text


def test_missing_recording_and_transcript_are_explained(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    page = owner.get(f"/calls/{key(p['priya'], 'call-2')}").text
    assert "No recording for this call" in page and "Sending recordings to this server is off" in page
    assert "No transcript for this call" in page and "Sending transcripts to this server is off" in page
    assert "/hold" not in page and "<audio" not in page
    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
    page = owner.get(f"/calls/{key(p['priya'], 'call-2')}").text
    assert "policy sends recordings, but none arrived" in page and "policy sends transcripts, but none arrived" in page
    page = owner.get(f"/calls/{key(p['ravi'], 'call-3')}").text
    assert 'class="card cform"' in page, "Call insights are on unless a deployment switches them off"
    page = owner.get(f"/calls/{key(p['ravi'], 'call-4')}").text
    assert "still arriving" in page and "1 of 3 parts" in page
    assert owner.get(f"/calls/{key(p['ravi'], 'nope')}").status_code == 403
    assert owner.get("/calls/rubbish").status_code == 403


def test_old_recording_links_land_on_the_call(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    r = owner.get(f"/recordings/{p['rec']}?msg=Legal%20hold%20off.", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/calls/{key(p['priya'], 'call-1')}?msg=Legal%20hold%20off."
    r = owner.get("/recordings?q=refund", follow_redirects=False)
    assert r.headers["location"] == "/calls?q=refund"
    assert "1 call mention" in owner.get("/recordings?q=refund").text
    held = owner.post(f"/recordings/{p['rec']}/hold", data={"csrf": csrf(owner, "/calls")}).text
    assert "Protected: this recording will not be deleted" in held and "Stop protecting" in held and "Call by Priya S" in held
    assert "Protected" in owner.get("/calls").text


def test_supervisor_sees_only_own_teams_calls(srv, tmp_path):
    p = seed(srv, tmp_path)
    sup = add_signin(srv, "supervisor", rights=["listen"], teams=[p["support"]])
    page = sup.get("/calls").text
    assert "Ravi K" in page and "Priya S</b>" not in page and "2 calls" in page
    assert "Billing inbound" not in page, "only their own teams in the team filter"
    assert sup.get(f"/calls/{key(p['priya'], 'call-1')}").status_code == 403
    assert sup.get(f"/recordings/{p['rec']}/audio").status_code == 403
    assert sup.get(f"/calls/{key(p['ravi'], 'call-3')}").status_code == 200
    rep = sup.get("/reports").text
    assert "Priya S" not in rep


def test_auditor_reads_but_cannot_hold_or_delete(srv, tmp_path):
    p = seed(srv, tmp_path)
    aud = add_signin(srv, "auditor", rights=["listen", "delete"])
    page = aud.get(f"/calls/{key(p['priya'], 'call-1')}").text
    assert "Call by Priya S" in page and f'src="/recordings/{p["rec"]}/audio"' in page
    assert "/delete" not in page and "/hold" not in page and "Download" not in page
    token = csrf(aud, "/calls")
    r = aud.post(f"/recordings/{p['rec']}/delete", data={"csrf": token}, follow_redirects=False)
    assert "right" in r.headers["location"]
    assert aud.post(f"/recordings/{p['rec']}/hold", data={"csrf": token}).status_code == 403
    with SessionLocal() as db:
        assert db.get(AgentFile, p["rec"]) is not None
    nolisten = add_signin(srv, "admin")
    page = nolisten.get(f"/calls/{key(p['priya'], 'call-1')}").text
    assert "do not have the right to listen" in page and "<audio" not in page


def test_owner_deletes_a_recording_and_the_call_stays(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    out = owner.post(f"/recordings/{p['rec']}/delete", data={"csrf": csrf(owner, "/calls")}).text
    assert "Recording deleted." in out
    page = owner.get(f"/calls/{key(p['priya'], 'call-1')}").text
    assert "No recording for this call" in page and "I was charged twice" in page


def test_reports_page_kpis_chart_team_filter_and_csv(srv, tmp_path):
    p = seed(srv, tmp_path)
    now = int(time.time() * 1000)
    with SessionLocal() as db:
        r = p["ravi"]
        for i, (typ, body) in enumerate((("call.summary", {"duration_s": 600, "features_pct": {"nc": 100, "accent": 0}}),
                                         ("preshift", {"verdict": "good"}), ("preshift", {"verdict": "bad"}), ("exposure", {"dose_pct": 86}))):
            db.add(AgentEvent(id=f"r{i}", org_id=srv["org_a"], device_id=r["dev"], user_id=r["uid"], type=typ, ts=now - 1000, body=body))
        db.add(AgentEvent(id="old", org_id=srv["org_a"], device_id=r["dev"], user_id=r["uid"], type="call.summary", ts=now - 9 * 86_400_000,
                          body={"duration_s": 60}))
        db.commit()
    owner = web(srv, "a@example.com")
    page = owner.get("/reports").text
    assert "Calls per day" in page and "Per agent" in page and "Over 80% hearing dose" not in page
    assert "Missed 1" in page and "86%" in page and "Tech support" in page and "Billing inbound" in page
    assert "200%" not in page and "too few calls in the 7 days before to compare" in page, "3 calls against 1: no % on so small a base"
    with SessionLocal() as db:
        for i in range(5):
            db.add(AgentEvent(id=f"old{i}", org_id=srv["org_a"], device_id=r["dev"], user_id=r["uid"], type="call.summary",
                              ts=now - 9 * 86_400_000, body={"duration_s": 60}))
        db.commit()
    assert "&#9660; 50%" in owner.get("/reports").text, "3 calls against 6 the week before: 50% fewer"
    team = owner.get(f"/reports?team={p['support']}").text
    assert "Ravi K" in team and "Priya S" not in team
    csvtext = owner.get(f"/reports?team={p['support']}&export=1").text
    assert csvtext.startswith("person,calls") and "Ravi K" in csvtext and "Priya S" not in csvtext
    assert owner.get("/reports?days=90").status_code == 200 and "Calls per week" in owner.get("/reports?days=90").text
    assert "Export calls (CSV)" in owner.get(f"/reports/person/{r['uid']}").text


def test_calls_without_an_id_stay_apart_and_odd_ids_find_their_summary(srv, tmp_path):
    """Summaries without a call id are separate calls (api.safe("") is "x"); a PC's id with characters the server cleans
    still finds its summary on the call page."""
    p = seed(srv, tmp_path)
    now = int(time.time() * 1000)
    with SessionLocal() as db:
        r = p["ravi"]
        for i, secs in enumerate((31, 42)):
            db.add(AgentEvent(id=f"n{i}", org_id=srv["org_a"], device_id=r["dev"], user_id=r["uid"], type="call.summary", ts=now - 1000 * (i + 1),
                              body={"duration_s": secs, "apps": [f"NoId{i}.exe"]}))
        db.add(AgentEvent(id="odd", org_id=srv["org_a"], device_id=r["dev"], user_id=r["uid"], type="call.summary", ts=now - 5000,
                          body={"call_id": "{AB CD}", "duration_s": 77, "apps": ["Odd.exe"]}))
        db.commit()
    owner = web(srv, "a@example.com")
    page = owner.get("/calls").text
    assert "7 calls" in page and "NoId0.exe" in page and "NoId1.exe" in page
    assert owner.get("/calls/e.n0").status_code == 200 and "NoId0.exe" in owner.get("/calls/e.n0").text
    odd = owner.get(f"/calls/{ui2_calls.call_key(p['ravi']['dev'], 'AB_CD')}")
    assert odd.status_code == 200 and "Odd.exe" in odd.text


def test_list_reads_only_the_newest_calls_and_says_so(srv):
    """With many PCs a period holds more calls than one page should read: the newest `cap` are kept, older parts are
    not mixed in, and the caller is told the list stopped."""
    base = int(time.time() * 1000) - 3_600_000
    with SessionLocal() as db:
        for i in range(6):
            db.add(AgentEvent(id=f"cap{i}", org_id="org-cap", device_id="pc-cap", user_id="u-cap", type="call.summary",
                              ts=base + i * 60_000, body={"call_id": f"c{i}", "duration_s": 30}))
        db.commit()
        calls, truncated = ui2_calls.gather(db, "org-cap", {"u-cap"}, base - 1, base + 3_600_000, cap=4)
        assert truncated and [c["call_id"] for c in calls] == ["c5", "c4", "c3", "c2"]
        calls, truncated = ui2_calls.gather(db, "org-cap", {"u-cap"}, base - 1, base + 3_600_000, cap=10)
        assert not truncated and len(calls) == 6
        assert ui2_calls.gather(db, "org-cap", {"someone-else"}, base - 1, base + 3_600_000)[0] == []


def test_call_page_survives_a_form_job_ending_while_it_loads(srv, tmp_path, monkeypatch):
    from licsrv.agent2 import askmodel

    class Ending(dict):
        """The job thread removes the key between `key in JOBS` and `JOBS[key]`."""
        def __contains__(self, k):
            return True

        def __getitem__(self, k):
            raise KeyError(k)

        def get(self, k, default=None):
            return default

    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    k = key(p["priya"], "call-1")
    monkeypatch.setattr(settings, "show_call_form", True)  # the form (and its "Reading" note) is off unless switched on
    monkeypatch.setattr(askmodel, "JOBS", Ending())
    r = owner.get(f"/calls/{k}")
    assert r.status_code == 200 and 'data-running="1"' not in r.text
    monkeypatch.setattr(askmodel, "JOBS", {k: {"started": time.time() - 7, "asked": 0}})
    assert 'data-running="1"' in owner.get(f"/calls/{k}").text


def test_system_quality_is_in_logs_for_admins_only_and_the_call_form_can_come_back(srv, tmp_path, monkeypatch):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    page = owner.get("/logs?tab=quality").text
    assert "No call quality data" not in page and "Open call" in page
    # Nothing is deleted: switching the setting on shows the Call form again.
    monkeypatch.setattr(settings, "show_call_form", True)
    assert 'class="card cform"' in owner.get(f"/calls/{key(p['priya'], 'call-1')}").text


def test_technical_lists_agents_and_shows_full_history_in_tabs(srv, tmp_path):
    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    page = owner.get("/technical").text
    assert page.count('class="kpi kpi-link"') == 4 and "Agents affected" in page and "/technical/errors?days=7" in page, "dashboard cards open the list"
    allp = owner.get("/technical/errors?days=366").text
    assert "All agents" in allp and "Errors and warnings" in allp, "one list of every agent's problems"
    assert "Priya S" in page and f"/technical/{p['priya']['uid']}" in page
    one = owner.get(f"/technical/{p['priya']['uid']}?days=366").text
    eu = f"/technical/{p['priya']['uid']}/errors"
    assert eu in one and "Errors and warnings" in owner.get(eu).text, "the card opens the errors page"
    assert 'class="kpi' not in one and "Errors and warnings" in one, "no cards on an agent's page; a button opens the list"
    assert "Errors and problems" in one and "hk=calls" not in one and "Call, " not in one and "Checks and hearing" in one and "App and PC" in one
    only = owner.get(f"/technical/{p['priya']['uid']}?days=366&hk=calls").text
    assert "Call, " not in only
    rep = owner.get(f"/reports/person/{p['priya']['uid']}?days=366").text
    assert "Features during calls" in one and "Speaker side" in one and "Features during calls" not in rep, "moved to Technical"
    assert 'id="errors"' not in one and 'id="errors"' not in rep and eu + "?" in one, "errors and warnings are on Technical, not the report"
    assert "Recording time" in rep and ">Technical" in rep and "<th>Warnings</th>" not in rep, "recording time tile, a Technical tab, no errors columns"
    assert "<th>Microphone</th>" not in rep, "no calls table under the day folds"
    assert f"/calls/{key(p['priya'], 'call-1')}" in rep, "each call opens its page"
    hist = rep.split('id="history"')[1].split('<div class="card flush">')[0]
    assert "dayfold" in hist and "Errors and problems" not in hist and "Checks and hearing" not in hist



def test_a_call_recorded_in_wav_parts_plays_as_one_file(srv, tmp_path):
    """Two WAV files of one call (the app stopped while the caller was quiet): one player, one file, laid on the call's
    time line with silence between, the overlap (pre-roll) played once; protect and delete cover both files."""
    import struct
    import wave as wavmod
    p = seed(srv, tmp_path)

    def wav(path, secs, level):
        with wavmod.open(str(path), "wb") as w:
            w.setnchannels(2), w.setsampwidth(2), w.setframerate(1000)
            w.writeframes(struct.pack("<hh", level, level) * (secs * 1000))
        return path

    a, b = wav(tmp_path / "pa.wav", 10, 1000), wav(tmp_path / "pb.wav", 5, 2000)
    with SessionLocal() as db:
        first = db.get(AgentFile, p["rec"])
        first.path, first.size, first.duration_s = str(a), a.stat().st_size, 10
        more = AgentFile(org_id=first.org_id, device_id=first.device_id, user_id=first.user_id, kind="recording", call_id="call-1",
                         fmt="wav", path=str(b), size=b.stat().st_size, complete=True, start_ms=first.start_ms + 20_000,
                         duration_s=5, name="call-1-2.wav")
        db.add(more)
        db.commit()
        more_id = more.id
    owner = web(srv, "a@example.com")
    page = owner.get(f"/calls/{key(p['priya'], 'call-1')}").text
    assert f'src="/recordings/{p["rec"]}/audio?whole=1"' in page and "recorded in 2 parts" not in page
    body = owner.get(f"/recordings/{p['rec']}/audio?whole=1").content
    with wavmod.open(io.BytesIO(body), "rb") as w:
        assert (w.getnchannels(), w.getframerate(), w.getnframes()) == (2, 1000, 25_000)
        frames = w.readframes(25_000)
    at = lambda s: struct.unpack_from("<h", frames, int(s * 1000) * 4)[0]  # noqa: E731
    assert (at(5), at(15), at(22)) == (1000, 0, 2000), "part 1, the silence between, part 2"
    # A part starting inside the previous one (its pre-roll): the overlap is played once.
    with SessionLocal() as db:
        db.get(AgentFile, more_id).start_ms = db.get(AgentFile, p["rec"]).start_ms + 8_000
        db.commit()
    from licsrv.agent2 import wavmix
    with SessionLocal() as db:
        recs = [db.get(AgentFile, p["rec"]), db.get(AgentFile, more_id)]
        out = wavmix.joined(wavmix.call_parts(recs), tmp_path / "j" / wavmix.joined_name(recs))
    with wavmod.open(str(out), "rb") as w:
        assert w.getnframes() == 13_000
    page = owner.get(f"/calls/{key(p['priya'], 'call-1')}").text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    owner.post(f"/recordings/{p['rec']}/hold", data={"csrf": csrf})
    with SessionLocal() as db:
        assert db.get(AgentFile, more_id).legal_hold, "protecting the call protects every file of it"
    owner.post(f"/recordings/{p['rec']}/hold", data={"csrf": csrf})
    owner.post(f"/recordings/{p['rec']}/delete", data={"csrf": csrf})
    with SessionLocal() as db:
        assert db.get(AgentFile, more_id) is None and db.get(AgentFile, p["rec"]) is None
    assert not a.exists() and not b.exists()

"""Agent API v2 (docs/agent-api-v2.md), the app's side: enrolment, signed requests, policy, events, logs, heartbeat and
commands, recordings, transcripts, live listen and updates."""

import gzip
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from conftest import login
from licsrv import tokens
from licsrv.agent2 import api, policy as pol
from licsrv.agent2.auth import signing_string
from licsrv.agent2.models import AgentCommand, AgentEvent, AgentFile, EnrollToken, ListenSession, Release, Team, Transcript, UserTeam
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.models import AdminUser, Device, License, User

PC = {"guid": "11111111-aaaa-bbbb-cccc-000000000001", "bios": "SN-A-0001", "cpu": "BFEBFBFF000906EA"}
CODE = tokens.make_device_code(PC)


class Agent:
    """A PC: its own key, and every v2 request signed the way the app signs it."""

    def __init__(self, app):
        self.key = Ed25519PrivateKey.generate()
        self.c = TestClient(app)
        self.dev = None
        self.last = 0

    def pub(self):
        return tokens.b64e(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    def enrol(self, token, **kw):
        body = {"enroll_token": token, "device_code": CODE, "device_pubkey": self.pub(), "app_version": "1.4.0", "hostname": "PC-1",
                "windows_user": "ACME\\ravi", **kw}
        r = self.c.post("/v2/agent/enrol", json=body)
        if r.status_code == 200:
            self.dev = r.json()["device_id"]
        return r

    def call(self, method, path, body=b"", ts=None, content_type="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.last = ts if ts is not None else max(int(time.time() * 1000), self.last + 1)
        sig = self.key.sign(signing_string(method, path, self.last, body))
        h = {"X-Device-Id": self.dev, "X-Timestamp": str(self.last), "X-Signature": tokens.b64e(sig), "Content-Type": content_type}
        return self.c.request(method, path, content=body, headers=h)


def make_token(world, org="org_a", **kw):
    with SessionLocal() as db:
        owner = db.query(AdminUser).filter(AdminUser.org_id == world[org]).first()
        text = api.new_token()
        db.add(EnrollToken(org_id=world[org], name="Floor 1", token_hash=api.hash_token(text), features=kw.pop("features", ["nc", "accent"]),
                           days=kw.pop("days", 60), created_by=owner.id, **kw))
        db.commit()
    return text


def set_policy(dev_id, scope, data, team_id=None):
    with SessionLocal() as db:
        dev = db.get(Device, dev_id)
        sid = {"org": dev.org_id, "user": dev.user_id, "team": team_id}[scope]
        pol.save(db, dev.org_id, scope, sid, data, None)
        db.commit()


@pytest.fixture()
def agent(world, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    a = Agent(world["app"])
    r = a.enrol(make_token(world))
    assert r.status_code == 200, r.text
    return a


def test_enrol_licenses_the_pc_and_finds_the_person_again(world, agent):
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        user = db.get(User, dev.user_id)
        assert user.name == "ravi" and db.get(License, dev.license_id).online
        uid = user.id
    # The same Windows user on a reinstalled PC: same person, the old license and PC are replaced (no second seat).
    again = Agent(world["app"])
    assert again.enrol(make_token(world)).status_code == 200
    with SessionLocal() as db:
        assert db.get(Device, again.dev).user_id == uid
        assert db.get(Device, agent.dev).status == "revoked"
        assert db.query(License).filter(License.user_id == uid, License.status == "active").count() == 1


def test_enrol_token_limits(world, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    assert Agent(world["app"]).enrol("CSE1-nope").status_code == 400
    one = make_token(world, max_uses=1)
    assert Agent(world["app"]).enrol(one, windows_user="ACME\\a").status_code == 200
    assert Agent(world["app"]).enrol(one, windows_user="ACME\\b").status_code == 409
    assert Agent(world["app"]).enrol(make_token(world, revoked=True)).status_code == 400
    assert Agent(world["app"]).enrol(make_token(world, features=["nc", "nope"])).status_code == 422


def test_signed_requests_refuse_replays_strangers_and_bad_clocks(world, agent):
    assert agent.call("POST", "/v2/agent/policy", {}).status_code == 200
    ts = agent.last
    assert agent.call("POST", "/v2/agent/policy", {}, ts=ts).status_code == 409, "same request again"
    assert agent.call("POST", "/v2/agent/policy", {}, ts=int(time.time() * 1000) - 3600_000).status_code == 409
    other = Agent(world["app"])
    other.dev = agent.dev  # someone else's key claiming this PC
    assert other.call("POST", "/v2/agent/policy", {}).status_code == 401
    with SessionLocal() as db:
        db.get(Device, agent.dev).status = "revoked"
        db.commit()
    assert agent.call("POST", "/v2/agent/policy", {}).status_code == 401


def test_policy_is_signed_merged_and_capped_by_the_plan(world, agent):
    p = agent.call("POST", "/v2/agent/policy", {}).json()
    doc = pol.verify(p["policy"], world["provider"].public_key())
    assert doc["dev"] == agent.dev and doc["features"]["nc"]["mode"] == "agent"
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        team = Team(org_id=dev.org_id, name="Night")
        db.add(team)
        db.flush()
        db.add(UserTeam(user_id=dev.user_id, team_id=team.id))
        db.commit()
        tid = team.id
    set_policy(agent.dev, "org", {"features": {"bvc": {"mode": "on"}}, "settings": {"recording": "always"}})
    set_policy(agent.dev, "team", {"features": {"accent": {"mode": "off"}}}, tid)
    set_policy(agent.dev, "user", {"settings": {"recording": "agent", "outbox_mb": 999999}})
    doc = pol.verify(agent.call("POST", "/v2/agent/policy", {}).json()["policy"], world["provider"].public_key())
    assert doc["features"]["bvc"]["mode"] == "on" and doc["features"]["accent"]["mode"] == "off"
    assert doc["settings"]["recording"] == "agent", "the person's own rule wins"
    assert doc["settings"]["outbox_mb"] == 50, "an out-of-range value is not stored"
    assert doc["ver"] >= 3
    with pytest.raises(tokens.TokenError):
        pol.verify(p["policy"][:-4] + "AAAA", world["provider"].public_key())


def test_events_are_stored_once_and_acked(world, agent):
    evs = [{"id": f"e{i}", "seq": i, "type": t, "ts": 1796000000000 + i, "body": {"duration_s": 60}} for i, t in
           enumerate(["call.summary", "preshift", "weird"])]
    assert agent.call("POST", "/v2/agent/events", {"events": evs}).json()["acked"] == ["e0", "e1", "e2"]
    assert agent.call("POST", "/v2/agent/events", {"events": evs}).json()["acked"] == ["e0", "e1", "e2"]
    with SessionLocal() as db:
        assert db.query(AgentEvent).count() == 3
        assert db.get(AgentEvent, "e2").type == "other.weird"
    assert agent.call("POST", "/v2/agent/events", {"events": [{}] * 201}).status_code == 422


def test_logs_are_kept_per_pc_and_day(world, agent):
    data = gzip.compress(b"line 1\nline 2\n")
    path = "/v2/agent/logs?name=clearspeak.log&day=2026-11-29"
    assert agent.call("POST", path, data, content_type="application/gzip").json() == {"stored": True}
    assert agent.call("POST", path, data, content_type="application/gzip").status_code == 200  # replaces
    with SessionLocal() as db:
        rows = db.query(AgentFile).filter(AgentFile.kind == "log").all()
        assert len(rows) == 1 and gzip.decompress(open(rows[0].path, "rb").read()).startswith(b"line 1")
    assert agent.call("POST", "/v2/agent/logs?name=../../x&day=bad", data).status_code == 422


def test_heartbeat_live_state_commands_and_updates(world, agent, tmp_path):
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        cid = api.queue_command(db, dev, "message", {"text": "Team meeting at 4"}, None).id
        f = tmp_path / "setup.exe"
        f.write_bytes(b"MZ installer")
        db.add(Release(org_id=dev.org_id, version="1.5.0", ring="everyone", path=str(f), filename="setup.exe",
                       sha256=hashlib.sha256(f.read_bytes()).hexdigest(), size=f.stat().st_size))
        db.add(Release(org_id=dev.org_id, version="1.6.0", ring="pilot", path=str(f), sha256="0" * 64, size=1))
        db.commit()
    r = agent.call("POST", "/v2/agent/heartbeat", {"state": "in_call", "in_call": True, "call_app": "Teams", "app_version": "1.4.0"}).json()
    assert [x["type"] for x in r["commands"]] == ["message"] and r["commands"][0]["args"]["text"] == "Team meeting at 4"
    assert r["update"]["version"] == "1.5.0", "the pilot release is not for the everyone ring"
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["commands"] == [], "not sent twice at once"
    agent.call("POST", "/v2/agent/command-result", {"id": cid, "ok": True})
    with SessionLocal() as db:
        assert db.get(AgentCommand, cid).ok is True
    got = agent.call("GET", "/v2/agent/update/1.5.0")
    assert got.status_code == 200 and got.content == b"MZ installer"
    assert agent.call("GET", "/v2/agent/update/9.9.9").status_code == 404
    set_policy(agent.dev, "org", {"settings": {"update_ring": "pilot"}})
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"]["version"] == "1.6.0"


def test_recordings_arrive_in_parts_and_need_recording_on(world, agent):
    blob = b"RIFF" + bytes(range(256)) * 100
    sha = hashlib.sha256(blob).hexdigest()
    half = len(blob) // 2

    def url(n):
        return f"/v2/agent/recordings?call_id=c1&part={n}&parts=2&sha256={sha}&format=wav&start=1796000000000&duration_s=42"

    off = agent.call("POST", url(0), blob[:half], content_type="application/octet-stream").json()
    assert off["dropped"] is True and off["complete"] is True, "off by default: the PC drops it, nothing is kept"
    with SessionLocal() as db:
        assert db.query(AgentFile).filter(AgentFile.kind == "recording").count() == 0
    set_policy(agent.dev, "org", {"settings": {"recording": "always"}})
    assert agent.call("POST", url(1), blob[half:], content_type="application/octet-stream").json() == {"received": [1], "complete": False}
    agent.call("POST", url(1), blob[half:], content_type="application/octet-stream")  # sent again: fine
    assert agent.call("POST", url(0), blob[:half], content_type="application/octet-stream").json()["complete"] is True
    with SessionLocal() as db:
        f = db.query(AgentFile).filter(AgentFile.kind == "recording").one()
        assert open(f.path, "rb").read() == blob and f.duration_s == 42


def test_every_recording_file_of_a_call_is_kept(world, agent):
    """A call recorded in two files (0.3.7 starts a new file after a pause): the second used to be answered "complete"
    without being saved, and the PC deleted it."""
    set_policy(agent.dev, "org", {"settings": {"recording": "always"}})
    first, second = b"RIFF" + b"a" * 4000, b"RIFF" + b"b" * 9000

    def send(blob, start):
        sha = hashlib.sha256(blob).hexdigest()
        return agent.call("POST", f"/v2/agent/recordings?call_id=c7&part=0&parts=1&sha256={sha}&format=wav&start={start}&duration_s=60",
                          blob, content_type="application/octet-stream").json()

    assert send(first, 1796000000000)["complete"] is True
    assert send(second, 1796000090000)["complete"] is True
    assert send(second, 1796000090000)["complete"] is True, "the same file again: already here, nothing new"
    with SessionLocal() as db:
        rows = db.query(AgentFile).filter(AgentFile.kind == "recording", AgentFile.call_id == "c7").order_by(AgentFile.created_at).all()
        assert [open(r.path, "rb").read() for r in rows] == [first, second]
        assert rows[0].path != rows[1].path and rows[1].name == "c7-2.wav"


def test_a_call_transcribed_in_parts_keeps_every_part_in_call_order(world, agent):
    """A call recorded in two files sends two transcripts (each timed from its own file) with the same call id: the
    second used to replace the first."""
    set_policy(agent.dev, "org", {"settings": {"transcript_upload": True}})
    one = [{"speaker": "agent", "start_ms": 1000, "end_ms": 3000, "text": "hello thank you for calling"},
           {"speaker": "caller", "start_ms": 600000, "end_ms": 602000, "text": "my bill is wrong"}]
    two = [{"speaker": "agent", "start_ms": 2000, "end_ms": 4000, "text": "anything else today"}]
    t0 = 1796000000000
    send = lambda segs, start: agent.call("POST", "/v2/agent/transcripts", {"call_id": "c11", "start_ms": start, "segments": segs}).json()
    assert send(one, t0) == {"stored": True}
    assert send(two, t0 + 2_260_000) == {"stored": True}
    assert send(two, t0 + 2_260_000) == {"stored": True}, "the same part again changes nothing"
    with SessionLocal() as db:
        t = db.query(Transcript).filter(Transcript.call_id == "c11").one()
        got = [(g["start_ms"], g["text"]) for g in t.segments]
    assert got == [(1000, "hello thank you for calling"), (600000, "my bill is wrong"), (2_262_000, "anything else today")]


def test_parts_from_an_older_app_are_placed_by_the_call_recordings():
    one = [{"speaker": "agent", "start_ms": 0, "end_ms": 5000, "text": "a"}]
    two = [{"speaker": "agent", "start_ms": 1000, "end_ms": 2000, "text": "b"}]
    # stored before this server kept parts: one plain transcript
    old = [{**g} for g in one]
    merged = api.merge_transcript(old, two, 0, [1796000000000, 1796000090000])
    assert [(g["start_ms"], g["text"]) for g in merged] == [(0, "a"), (91000, "b")]
    alone = api.merge_transcript([], two, 0, [])
    assert [(g["start_ms"], g["text"]) for g in alone] == [(1000, "b")]
    nostart = api.merge_transcript(api.merge_transcript([], one, 0, []), two, 0, [])
    assert [g["start_ms"] for g in nostart] == [0, 7000], "unknown starts: one part after the other"


def test_transcripts_keep_numbers_unless_the_rules_hide_them(world, agent):
    segs = [{"speaker": "caller", "start_ms": 0, "end_ms": 900, "text": "my card is 4111 1111 1111 1111 and mail a@b.com"},
            {"speaker": "agent", "start_ms": 900, "end_ms": 1500, "text": "thank you"}]
    r = agent.call("POST", "/v2/agent/transcripts", {"call_id": "c9", "segments": segs})
    assert r.json()["dropped"] is True and "switched off" in r.json()["detail"], "not kept while transcript_upload is off (the default)"
    with SessionLocal() as db:
        assert db.query(Transcript).count() == 0
    set_policy(agent.dev, "org", {"settings": {"transcript_upload": True}})
    assert agent.call("POST", "/v2/agent/transcripts", {"call_id": "c9", "segments": segs}).json() == {"stored": True}
    with SessionLocal() as db:
        t = db.query(Transcript).one()
        assert "4111 1111 1111 1111" in t.text and "a@b.com" in t.text and "[masked]" not in t.text, "kept: hiding is off by default"
    set_policy(agent.dev, "org", {"settings": {"transcript_upload": True, "transcript_mask": True}})
    assert agent.call("POST", "/v2/agent/transcripts", {"call_id": "c10", "segments": segs}).json() == {"stored": True}
    with SessionLocal() as db:
        t = db.query(Transcript).filter(Transcript.call_id == "c10").one()
        assert "4111" not in t.text and "a@b.com" not in t.text and "[masked]" in t.text and "thank you" in t.text, "hidden when the rules say so"


def test_transcript_lines_are_kept_in_the_order_they_were_said(world, agent):
    set_policy(agent.dev, "org", {"settings": {"transcript_upload": True}})
    # Each side's lines arrive as they are transcribed: the agent's line finished first but was said later.
    segs = [{"speaker": "agent", "start_ms": 44000, "end_ms": 46000, "text": "let me check"},
            {"speaker": "caller", "start_ms": 42000, "end_ms": 45000, "text": "is it down"},
            {"speaker": "agent", "start_ms": 1000, "end_ms": 3000, "text": "hello"}]
    assert agent.call("POST", "/v2/agent/transcripts", {"call_id": "c10", "segments": segs}).json() == {"stored": True}
    with SessionLocal() as db:
        t = db.query(Transcript).filter(Transcript.call_id == "c10").one()
        assert [g["text"] for g in t.segments] == ["hello", "is it down", "let me check"]


def test_live_listen_only_for_an_open_session_of_this_pc(world, agent):
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        s = ListenSession(org_id=dev.org_id, device_id=dev.id, created_by=db.query(AdminUser).first().id)
        db.add(s)
        db.commit()
        sid = s.id
    r = agent.call("POST", f"/v2/agent/listen/{sid}?seq=1", b"\x01\x00" * 100, content_type="application/octet-stream")
    assert r.json() == {"continue": True}
    seq, data = api.LISTEN.after(sid, 0)
    assert seq == 1 and len(data) == 200
    assert agent.call("POST", "/v2/agent/listen/nope?seq=2", b"\x00", content_type="application/octet-stream").json() == {"continue": False}
    api.LISTEN.drop(sid)


def test_existing_v1_activation_still_works_beside_v2(world):
    c = login(world, "a")
    uid = c.post("/v1/users", json={"name": "Old way"}).json()["id"]
    assert c.post("/v1/activation-codes", json={"user_id": uid, "features": ["nc"], "days": 30}).status_code == 201


def test_enrolment_respects_the_plan_seats(world, tmp_path, monkeypatch):
    from licsrv.models import Org

    monkeypatch.setattr(settings, "data_dir", tmp_path)
    with SessionLocal() as db:
        org = db.get(Org, world["org_a"])
        used = __import__("licsrv.service", fromlist=["seats_used"]).seats_used(db, org.id)
        org.seats = used + 1
        db.commit()
    tok = make_token(world)
    first = Agent(world["app"])
    assert first.enrol(tok, windows_user="ACME\seat1").status_code == 200
    second = Agent(world["app"])
    r = second.enrol(tok, windows_user="ACME\seat2")
    assert r.status_code in (402, 403, 409), r.text
    assert "seat" in r.text.lower()


def test_switching_off_reaches_the_pc_and_enrolling_again_does_not_undo_it(world, agent):
    """The admin switches off the person, the license or the organisation: the next heartbeat says so (and carries no
    commands); revoking the PC answers 401. The same installer cannot quietly bring an admin-blocked PC back."""
    beat = lambda: agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "1.4.0"})
    assert beat().json()["access"] == {"ok": True, "reason": ""}
    from licsrv.models import Org
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        org = db.get(Org, dev.org_id)
        org.status = "suspended"
        db.commit()
    assert "suspended" in beat().json()["access"]["reason"]
    with SessionLocal() as db:
        db.get(Org, db.get(Device, agent.dev).org_id).status = "active"
        lic = db.get(License, db.get(Device, agent.dev).license_id)
        lic.status, lic.revoked_reason = "revoked", "left the company"
        db.commit()
    off = beat().json()
    assert off["access"]["ok"] is False and "revoked" in off["access"]["reason"] and off["commands"] == []
    # Same installer, same Windows user, same PC: refused, so the admin's switch-off sticks.
    r = Agent(world["app"]).enrol(make_token(world))
    assert r.status_code == 403 and "activation code" in r.json()["detail"]
    with SessionLocal() as db:
        db.get(User, db.get(Device, agent.dev).user_id).active = False
        db.commit()
    assert "switched off your ClearSpeak access" in beat().json()["access"]["reason"]
    r = Agent(world["app"]).enrol(make_token(world))
    assert r.status_code == 403 and "switched off your ClearSpeak access" in r.json()["detail"]
    with SessionLocal() as db:
        db.get(Device, agent.dev).status = "revoked"
        db.commit()
    assert beat().status_code == 401

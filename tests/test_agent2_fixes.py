"""Agent API v2: fixes from the December review (heartbeat without a certificate, versions, dropped uploads, listen
sessions nobody watches, problem history, clean-up, masking, commands, events, missing release files)."""

import hashlib

from licsrv.agent2 import api
from licsrv.agent2.models import Release
from licsrv.db import SessionLocal
from licsrv.models import Device
from licsrv.onprem.link import NotActivated

from test_agent2 import agent, set_policy  # noqa: F401 - the `agent` fixture


class NoCertificate:
    """An Admin Server signer whose certificate has ended: every signature is refused."""

    def __init__(self, inner):
        self.inner = inner
        self.chain = []

    def sign(self, data):
        raise NotActivated("certificate ended")

    def public_key(self):
        return self.inner.public_key()


def add_release(dev_id, tmp_path, version="1.5.0", ring="everyone", name="setup.exe"):
    f = tmp_path / name
    f.write_bytes(b"MZ installer " + version.encode())
    with SessionLocal() as db:
        dev = db.get(Device, dev_id)
        db.add(Release(org_id=dev.org_id, version=version, ring=ring, path=str(f), filename=name,
                       sha256=hashlib.sha256(f.read_bytes()).hexdigest(), size=f.stat().st_size))
        db.commit()
    return f


def test_heartbeat_works_when_the_certificate_has_ended(world, agent, tmp_path, monkeypatch):
    add_release(agent.dev, tmp_path)
    monkeypatch.setattr(world["app"].state, "keys", NoCertificate(world["app"].state.keys))
    r = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"})
    assert r.status_code == 200, r.text
    assert r.json()["update"] is None and r.json()["access"]["ok"] is True


def test_versions_compare_as_the_same_build_and_pre_releases_come_first():
    vt = api.version_tuple
    assert vt("1.4.0") == vt("1.4.0.0") == vt("v1.4.0") == vt("1.4.0+build7")
    assert vt("1.5.0-rc1") < vt("1.5.0") < vt("1.5.0.1")
    assert vt("1.4.0") < vt("1.5.0-rc1")
    assert vt("") < vt("0.0.1")


def test_a_release_named_like_an_msi_is_not_offered_again(world, agent, tmp_path):
    add_release(agent.dev, tmp_path, version="1.4.0.0")
    add_release(agent.dev, tmp_path, version="1.4.1-rc1", ring="pilot", name="rc.exe")
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"] is None
    set_policy(agent.dev, "org", {"settings": {"update_ring": "pilot"}})
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"]["version"] == "1.4.1-rc1"
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.1"}).json()["update"] is None, "the final is newer"


def test_uploads_switched_off_mid_shift_are_dropped_not_refused(world, agent):
    """A 403 stopped the PC's upload queue for good; the PC deletes what the rules say not to keep and goes on."""
    set_policy(agent.dev, "org", {"settings": {"recording": "always", "transcript_upload": True}})
    blob = b"RIFF" + b"x" * 3000
    sha = hashlib.sha256(blob).hexdigest()
    url = f"/v2/agent/recordings?call_id=c21&part=0&parts=2&sha256={sha}&format=wav&start=1796000000000"
    assert agent.call("POST", url, blob[:1500], content_type="application/octet-stream").json()["complete"] is False
    set_policy(agent.dev, "org", {"settings": {"recording": "never", "transcript_upload": True}})
    r = agent.call("POST", url.replace("part=0", "part=1"), blob[1500:], content_type="application/octet-stream")
    assert r.status_code == 200 and r.json()["complete"] is True and r.json()["dropped"] is True
    t = agent.call("POST", "/v2/agent/transcripts", {"call_id": "c21", "segments": [{"speaker": "agent", "start_ms": 0, "end_ms": 9, "text": "hi"}]})
    assert t.json() == {"stored": True}, "transcripts still allowed are kept"


def test_a_listening_session_nobody_watches_stops_the_pc(world, agent, monkeypatch):
    from licsrv.agent2.models import ListenSession
    from licsrv.models import AdminUser

    with SessionLocal() as db:
        s = ListenSession(org_id=world["org_a"], device_id=agent.dev, created_by=db.query(AdminUser).first().id)
        db.add(s)
        db.commit()
        sid = s.id
    send = lambda n: agent.call("POST", f"/v2/agent/listen/{sid}?seq={n}", b"\x01\x00" * 50, content_type="application/octet-stream").json()
    assert send(1) == {"continue": True}
    assert api.LISTEN.after(sid, 0)[0] == 1, "the page is listening"
    assert send(2) == {"continue": True}
    clock = api.time.time() + api.LISTEN_IDLE_S + 5  # the page was closed without Stop
    monkeypatch.setattr(api.time, "time", lambda: clock)
    assert send(3) == {"continue": False}
    assert "nobody was listening" in api.LISTEN.ended(sid)
    with SessionLocal() as db:
        assert db.get(ListenSession, sid).ended_at is not None
    monkeypatch.undo()
    assert api.LISTEN.after(sid, 0) == (0, b""), "the sound kept so far is gone"
    assert send(4) == {"continue": False}
    api.LISTEN.drop(sid)


def _status_events(dev_id):
    from licsrv.agent2.models import AgentEvent

    with SessionLocal() as db:
        return [(e.type, e.ts) for e in db.query(AgentEvent).filter(AgentEvent.device_id == dev_id, AgentEvent.type.like("status.%"))
                .order_by(AgentEvent.ts)]


def test_a_problem_is_recorded_only_once_it_lasts(world, agent, monkeypatch):
    """A PC flipping to "attention" for a beat during a call wrote a problem and a cleared pair each time."""
    monkeypatch.setattr(api, "PROBLEM_SETTLE_S", 30)
    clock = [api.time.time()]
    monkeypatch.setattr(api.time, "time", lambda: clock[0])

    def beat(after_s, **st):
        clock[0] += after_s
        assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.7", **st}).status_code == 200

    real_now = api.datetime

    class Clock(real_now):
        @classmethod
        def now(cls, tz=None):
            return real_now.fromtimestamp(clock[0], tz)

    monkeypatch.setattr(api, "datetime", Clock)
    beat(0, state="ok")
    for _ in range(5):  # a blip of one beat, again and again
        beat(10, state="attention", problem="running, saving CPU (step 1)")
        beat(10, state="ok")
    assert _status_events(agent.dev) == []
    start = clock[0] + 10
    for _ in range(4):  # it stays: recorded, dated from its first beat
        beat(10, state="attention", problem="running, saving CPU (step 1)")
    assert _status_events(agent.dev) == [("status.problem", int(start * 1000))]
    beat(10, state="ok")
    beat(10, state="attention", problem="running, saving CPU (step 2)")  # one clean beat: not fixed yet
    beat(10, state="ok")
    for _ in range(3):
        beat(10, state="ok")
    assert [t for t, _ in _status_events(agent.dev)] == ["status.problem", "status.cleared"]


def test_a_problem_ends_when_the_pc_went_quiet_or_was_replaced(world, agent, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from licsrv.agent2.models import AgentEvent, AgentLive

    agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.7", "state": "attention", "problem": "running, saving CPU (step 1)"})
    shut = datetime.now(timezone.utc) - timedelta(hours=14)  # switched off at the end of the shift, still struggling
    with SessionLocal() as db:
        db.get(AgentLive, agent.dev).last_at = shut
        for e in db.query(AgentEvent).filter(AgentEvent.device_id == agent.dev, AgentEvent.type == "status.problem"):
            e.ts = int((shut - timedelta(hours=2)).timestamp() * 1000)
        db.commit()
    agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.7", "state": "ok"})
    ev = _status_events(agent.dev)
    assert [t for t, _ in ev] == ["status.problem", "status.cleared"]
    assert abs(ev[1][1] - shut.timestamp() * 1000) < 1000, "ended when it went quiet, not the next morning"
    # Enrolled again on the same PC: the old device id never sends another heartbeat, so its problem is closed now.
    agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.7", "state": "error", "problem": "microphone sends no sound"})
    from test_agent2 import Agent, make_token

    again = Agent(world["app"])
    assert again.enrol(make_token(world)).status_code == 200
    assert [t for t, _ in _status_events(agent.dev)][-1] == "status.cleared"
    # Revoked by the admin: closed at once too.
    again.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.7", "state": "error", "problem": "microphone sends no sound"})
    from licsrv import agent_api

    with SessionLocal() as db:
        agent_api.revoke_device(db, db.get(Device, again.dev), "left the company")
        db.commit()
    assert [t for t, _ in _status_events(again.dev)] == ["status.problem", "status.cleared"]


def test_a_pc_on_a_slow_heartbeat_stays_online_between_beats(monkeypatch):
    from datetime import datetime, timedelta, timezone

    from licsrv.agent2.models import AgentLive

    monkeypatch.setenv("LICSRV_HEARTBEAT_S", "120")
    live = AgentLive(device_id="d", org_id="o", user_id="u", last_at=datetime.now(timezone.utc) - timedelta(seconds=110))
    assert api.online_seconds() == 360 and api.is_online(live)
    monkeypatch.delenv("LICSRV_HEARTBEAT_S")
    assert api.online_seconds() == api.ONLINE_SECONDS and not api.is_online(live)


def test_clean_up_removes_part_files_of_unfinished_recordings(world, agent):
    import os
    from datetime import datetime, timedelta, timezone

    from licsrv.agent2 import worker
    from licsrv.agent2.models import AgentFile

    parts = api.data_dir() / "parts"

    def folder(name, days_old=0):
        d = parts / name
        d.mkdir(parents=True)
        (d / "00000").write_bytes(b"part")
        t = (datetime.now(timezone.utc) - timedelta(days=days_old)).timestamp()
        os.utime(d, (t, t))
        return d

    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        old = datetime.now(timezone.utc) - timedelta(days=400)
        rows = [AgentFile(org_id=dev.org_id, device_id=dev.id, user_id=dev.user_id, kind="recording", call_id=c, parts=[0],
                          parts_total=2, complete=False, created_at=when) for c, when in (("abandoned", old), ("uploading", datetime.now(timezone.utc)))]
        db.add_all(rows)
        db.flush()
        expired, uploading = folder(rows[0].id), folder(rows[1].id, days_old=10)
        db.commit()
    orphan, fresh = folder("no-such-row", days_old=10), folder("just-made", days_old=0)
    with SessionLocal() as db:
        out = worker.sweep(db)
    assert not expired.exists() and not orphan.exists(), "the row went, or there never was one"
    assert uploading.exists() and fresh.exists(), "a recording still arriving keeps its parts"
    assert out["parts"] == 1


def test_masking_counts_digits_not_characters():
    assert api.mask("install on 2026-12-15 please") == "install on 2026-12-15 please"
    assert api.mask("ticket 12 34 56 78") == "ticket 12 34 56 78"
    assert api.mask("call me on +91 98765 43210 today") == "call me on [masked] today"
    assert api.mask("office (555) 010-0147") == "office [masked]"
    assert api.mask("card 4111 1111 1111 1111") == "card [masked]"
    assert api.mask("mail test.user@example.com") == "mail [masked]"


def test_a_sign_out_waiting_for_a_pc_away_a_month_is_kept(world, agent):
    from datetime import datetime, timedelta, timezone

    from licsrv.agent2 import worker
    from licsrv.agent2.models import AgentCommand

    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        out = api.queue_command(db, dev, "sign_out", {}, None).id
        msg = api.queue_command(db, dev, "message", {"text": "hi"}, None).id
        done = api.queue_command(db, dev, "collect_logs", {}, None)
        done.done_at = datetime.now(timezone.utc)
        old = datetime.now(timezone.utc) - timedelta(days=31)
        for c in db.query(AgentCommand).filter(AgentCommand.device_id == dev.id):
            c.created_at = old
            if c.expires_at:
                c.expires_at = old + timedelta(hours=24)
        db.commit()
        worker.sweep(db)
        left = [c.id for c in db.query(AgentCommand).filter(AgentCommand.device_id == dev.id)]
    assert left == [out] and msg not in left
    assert [c["type"] for c in agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["commands"]] == ["sign_out"]


def test_commands_are_not_marked_delivered_while_access_is_off(world, agent):
    from licsrv.agent2.models import AgentCommand
    from licsrv.models import User

    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        cid = api.queue_command(db, dev, "message", {"text": "hello"}, None).id
        db.get(User, dev.user_id).active = False
        db.commit()
    r = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()
    assert r["access"]["ok"] is False and r["commands"] == []
    with SessionLocal() as db:
        assert db.get(AgentCommand, cid).delivered_at is None


def test_events_with_a_bad_time_are_kept_and_acked(world, agent):
    from licsrv.agent2.models import AgentEvent

    evs = [{"id": "b1", "seq": "x", "type": "perf", "ts": "yesterday", "body": {}},
           {"id": "b2", "seq": 2, "type": "perf", "ts": 10 ** 30, "body": {}},
           {"id": "g3", "seq": 3, "type": "perf", "ts": 1796000000000, "body": {}}]
    assert agent.call("POST", "/v2/agent/events", {"events": evs}).json()["acked"] == ["b1", "b2", "g3"]
    with SessionLocal() as db:
        b1 = db.get(AgentEvent, "b1")
        assert b1.seq == 0 and abs(b1.ts - api.time.time() * 1000) < 60_000, "stored with the server's time"
        assert db.get(AgentEvent, "g3").ts == 1796000000000


def test_a_release_whose_file_is_gone_is_not_offered(world, agent, tmp_path):
    add_release(agent.dev, tmp_path, version="1.5.0")
    gone = add_release(agent.dev, tmp_path, version="1.6.0", name="newer.exe")
    gone.unlink()
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"]["version"] == "1.5.0"

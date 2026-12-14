"""Speech-to-text on the Admin Server: each side of a recording transcribed on its own, a call in several files laid
out on the call's time line, numbers masked, calls with a missing or partial transcript found by the sweep (only when
the person's policy sends transcripts), and the call page's "Transcribe on this server" button."""

import struct
import time
import wave
from collections import namedtuple
from types import SimpleNamespace

import pytest

from licsrv.agent2 import asr
from licsrv.agent2 import policy as pol
from licsrv.agent2.models import AgentFile, Transcript
from licsrv.db import SessionLocal
from licsrv.models import AuditLog
from test_agent2_web import add_signin, csrf, web
from test_ui2_calls import key, seed, srv  # noqa: F401 - the fixture

pytest.importorskip("numpy")

Seg = namedtuple("Seg", "start end text no_speech_prob avg_logprob")


class FakeModel:
    """Says where each side is loud: one line per second of sound, the text naming the second."""

    def transcribe(self, audio, **kw):
        import numpy as np

        out = []
        for s in range(len(audio) // asr.RATE):
            if np.abs(audio[s * asr.RATE:(s + 1) * asr.RATE]).mean() > 0.05:
                out.append(Seg(float(s), s + 0.9, f" second {s} card 4111111111111111", 0.01, -0.2))
        out.append(Seg(0.0, 0.5, " Thank you.", 0.9, -1.5))  # a typical line made up on noise: dropped
        return iter(out), None


def stereo(path, secs, agent_secs, caller_secs, rate=asr.RATE):
    """A WAV where the agent (left) is loud in agent_secs and the caller (right) in caller_secs."""
    frames = bytearray()
    for i in range(secs * rate):
        s = i // rate
        a = 12000 if s in agent_secs and i % 2 else -12000 if s in agent_secs else 0
        c = 12000 if s in caller_secs and i % 2 else -12000 if s in caller_secs else 0
        frames += struct.pack("<hh", a, c)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(2), w.setsampwidth(2), w.setframerate(rate)
        w.writeframes(bytes(frames))
    return path


def test_each_side_is_transcribed_on_its_own(tmp_path):
    p = stereo(tmp_path / "a.wav", 4, {0, 1}, {2, 3})
    lines = asr.transcribe_file(str(p), FakeModel())
    assert [(g["speaker"], g["start_ms"]) for g in lines] == [("agent", 0), ("agent", 1000), ("caller", 2000), ("caller", 3000)]
    assert all("[masked]" not in g["text"] for g in lines), "masked when stored, only if the rules hide numbers"
    assert not any("Thank you" in g["text"] for g in lines)


def test_other_sample_rates_are_resampled(tmp_path):
    p = stereo(tmp_path / "b.wav", 2, {1}, set(), rate=8000)
    side = asr.read_side(str(p), 0)
    assert abs(len(side) - 2 * asr.RATE) <= 1
    assert asr.read_side(str(p), 5) is None


def test_a_call_in_two_files_is_laid_out_by_their_starts(tmp_path):
    a, b = stereo(tmp_path / "1.wav", 3, {0}, set()), stereo(tmp_path / "2.wav", 3, set(), {1})
    r1 = SimpleNamespace(id="a", complete=True, path=str(a), fmt="wav", start_ms=1_000_000, duration_s=3, created_at=None)
    r2 = SimpleNamespace(id="b", complete=True, path=str(b), fmt="wav", start_ms=1_010_000, duration_s=3, created_at=None)
    lines = asr.transcribe_call([r2, r1], FakeModel())
    assert [(g["speaker"], g["start_ms"], g["part"], g["src"]) for g in lines] == [("agent", 0, 0, "server"), ("caller", 11000, 1, "server")]
    assert [g["rid"] for g in lines] == ["a", "b"]


def test_what_counts_as_missing_or_partial():
    rec = SimpleNamespace(id="r", complete=True, fmt="wav", duration_s=100)
    assert asr.needs_it(None, [rec]) and asr.needs_it([], [rec])
    assert asr.needs_it([{"start_ms": 0, "end_ms": 30_000, "text": "x"}], [rec])
    assert not asr.needs_it([{"start_ms": 0, "end_ms": 90_000, "text": "x"}], [rec])
    assert not asr.needs_it([{"start_ms": 0, "end_ms": 1000, "text": "x", "src": "server", "rid": "r"}], [rec])
    assert not asr.needs_it(None, [SimpleNamespace(id="r", complete=False, fmt="wav", duration_s=100)])


@pytest.fixture()
def ready(monkeypatch):
    monkeypatch.setattr(asr, "available", lambda: True)
    monkeypatch.setattr(asr, "_get_model", lambda: FakeModel())
    monkeypatch.setattr(asr, "SYNC", True)
    monkeypatch.setattr(asr, "MIN_AGE_S", 0)
    asr.JOBS.clear(), asr.LAST.clear()


def _real_audio(p, tmp_path):
    path = stereo(tmp_path / "call1.wav", 4, {0}, {2})
    with SessionLocal() as db:
        f = db.get(AgentFile, p["rec"])
        f.path, f.duration_s = str(path), 4
        t = db.query(Transcript).filter(Transcript.call_id == "call-1").one()
        t.segments = [{"speaker": "agent", "start_ms": 0, "end_ms": 900, "text": "Hello"}]  # covers under half
        db.commit()


def test_the_call_page_transcribes_a_partial_call_on_this_server(srv, tmp_path, ready):  # noqa: F811
    p = seed(srv, tmp_path)
    _real_audio(p, tmp_path)
    owner = web(srv, "a@example.com")
    k = key(p["priya"], "call-1")
    page = owner.get(f"/calls/{k}").text
    assert "/calls-transcribe" not in page  # transcripts are off in the policy: nothing is made here
    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
    page = owner.get(f"/calls/{k}").text
    assert "/calls-transcribe" not in page and "covers only about 22%" in page and "by itself" in page
    r = owner.post("/calls-transcribe", data={"csrf": csrf(owner, f"/calls/{k}"), "key": k}, follow_redirects=False)
    assert r.status_code == 303
    with SessionLocal() as db:
        t = db.query(Transcript).filter(Transcript.call_id == "call-1").one()
        assert [(g["speaker"], g["src"]) for g in t.segments] == [("agent", "server"), ("caller", "server")]
        assert "second 2" in t.text
        assert db.query(AuditLog).filter(AuditLog.action == "server_transcribe_call").count() == 1
    page = owner.get(f"/calls/{k}").text
    assert "made on this server from the recording" in page and "Transcribe again on this server" not in page


def test_auditors_cannot_start_it(srv, tmp_path, ready):  # noqa: F811
    p = seed(srv, tmp_path)
    _real_audio(p, tmp_path)
    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
    aud = add_signin(srv, "auditor")
    k = key(p["priya"], "call-1")
    assert "/calls-transcribe" not in aud.get(f"/calls/{k}").text
    r = aud.post("/calls-transcribe", data={"csrf": csrf(aud, f"/calls/{k}"), "key": k}, follow_redirects=False)
    assert r.status_code == 403


def test_the_sweep_finds_partial_calls_once_and_only_with_transcripts_on(srv, tmp_path, ready):  # noqa: F811
    p = seed(srv, tmp_path)
    _real_audio(p, tmp_path)
    with SessionLocal() as db:
        assert asr.due(db) == []  # policy off
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
        assert [d[0] for d in asr.due(db)] == [key(p["priya"], "call-1")]
    assert asr.sweep_once(SessionLocal) == 1
    with SessionLocal() as db:
        assert asr.due(db) == []  # done (and tried): not again
        t = db.query(Transcript).filter(Transcript.call_id == "call-1").one()
        assert t.segments[0]["src"] == "server"


def test_a_broken_file_is_reported_not_raised(srv, tmp_path, ready):  # noqa: F811
    p = seed(srv, tmp_path)  # call-1's file is not a real WAV
    k = key(p["priya"], "call-1")
    asr.start_job(k, srv["org_a"], p["priya"]["dev"], p["priya"]["uid"], "call-1", SessionLocal)
    assert k not in asr.JOBS and asr.LAST[k]
    assert time.time() - asr._tried()[k] < 60


def test_a_late_pc_transcript_does_not_repeat_the_server_s_lines(srv, tmp_path, ready):  # noqa: F811
    from test_agent2 import Agent, make_token

    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
    monkey_dir = tmp_path
    a = Agent(srv["app"])
    assert a.enrol(make_token(srv)).status_code == 200
    first = a.call("POST", "/v2/agent/transcripts", {"call_id": "c9", "segments": [{"speaker": "agent", "start_ms": 0, "end_ms": 900, "text": "part one"}]})
    assert first.status_code == 200
    second = a.call("POST", "/v2/agent/transcripts", {"call_id": "c9", "segments": [{"speaker": "caller", "start_ms": 0, "end_ms": 900, "text": "part two"}]})
    assert second.json()["stored"] is True
    with SessionLocal() as db:
        t = db.query(Transcript).filter(Transcript.call_id == "c9").one()
        assert "part one" in t.text and "part two" in t.text  # search finds every part
        t.segments = [{"speaker": "agent", "start_ms": 0, "end_ms": 900, "text": "made here", "src": "server"}]
        db.commit()
    assert a.call("POST", "/v2/agent/transcripts", {"call_id": "c9", "segments": [{"speaker": "agent", "start_ms": 0, "end_ms": 900, "text": "late"}]}).json()["stored"]
    with SessionLocal() as db:
        assert [g["text"] for g in db.query(Transcript).filter(Transcript.call_id == "c9").one().segments] == ["made here"]
    assert monkey_dir


def test_a_file_that_arrives_after_the_server_transcribed_the_call_is_transcribed_too():
    one = SimpleNamespace(id="r1", complete=True, fmt="wav", duration_s=60)
    two = SimpleNamespace(id="r2", complete=True, fmt="wav", duration_s=60)
    made = [{"speaker": "agent", "start_ms": 0, "end_ms": 1000, "text": "x", "src": "server", "rid": "r1"}]
    assert not asr.needs_it(made, [one])
    assert asr.needs_it(made, [one, two])


def test_the_pc_transcript_that_arrived_meanwhile_is_kept(srv, tmp_path, ready):  # noqa: F811
    p = seed(srv, tmp_path)
    rec = SimpleNamespace(id="r1", complete=True, fmt="wav", duration_s=10)
    with SessionLocal() as db:  # call-1 has the PC's transcript reaching 76 s: it covers a 10 s file
        kept = asr._store(db, srv["org_a"], p["priya"]["dev"], p["priya"]["uid"], "call-1", [{"text": "server"}], [rec])
        assert kept is False
        t = db.query(Transcript).filter(Transcript.call_id == "call-1").one()
        assert "duplicate charge" in t.text


def test_the_sweep_waits_until_an_upload_has_just_finished(srv, tmp_path, ready, monkeypatch):  # noqa: F811
    p = seed(srv, tmp_path)
    _real_audio(p, tmp_path)
    monkeypatch.setattr(asr, "MIN_AGE_S", 3600)
    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
        assert asr.due(db) == []  # the file was written just now


def test_a_call_already_complete_is_not_loaded_again_by_every_sweep(srv, tmp_path, ready, monkeypatch):  # noqa: F811
    p = seed(srv, tmp_path)
    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        f = db.get(AgentFile, p["rec"])
        f.duration_s = 60  # the PC's transcript reaches 76 s: complete
        db.commit()
        asr._checked.clear()
        assert asr.due(db) == []
        assert key(p["priya"], "call-1") in asr._checked
        calls = []
        monkeypatch.setattr(asr, "needs_it", lambda *a: calls.append(a) or False)
        asr.due(db)
        assert calls == []


def test_two_starts_for_one_call_make_one_job(monkeypatch):
    monkeypatch.setattr(asr, "SYNC", True)  # the stub leaves the job "running"
    monkeypatch.setattr(asr, "run_job", lambda *a: None)
    asr.JOBS.clear()
    assert asr.start_job("c.x.y", "o", "d", "u", "y", None) is True
    assert asr.start_job("c.x.y", "o", "d", "u", "y", None) is False
    asr.JOBS.clear()


def test_lines_jump_to_their_place_in_the_file_that_plays():
    from licsrv.ui2 import calls

    one = SimpleNamespace(start_ms=1_000_000, duration_s=60)
    two = SimpleNamespace(start_ms=1_100_000, duration_s=300)
    assert calls.play_window(two, [one, two]) == (100_000, 302_000)
    assert calls.play_window(one, [one, two]) == (0, 62_000)
    assert calls.play_window(None, []) == (0, 0)


def test_the_calls_list_transcribes_one_call_or_all_without_a_full_transcript(srv, tmp_path, ready):  # noqa: F811
    p = seed(srv, tmp_path)
    _real_audio(p, tmp_path)
    with SessionLocal() as db:
        pol.save(db, srv["org_a"], "org", srv["org_a"], {"settings": {"recording": "always", "transcript_upload": True}}, None)
        db.commit()
    owner = web(srv, "a@example.com")
    k = key(p["priya"], "call-1")
    page = owner.get("/calls?days=7").text
    # The list has no transcribe buttons (rows open the call; the server transcribes by itself); the request still works.
    assert "without a full transcript" not in page and "calls-transcribe" not in page and f'data-href="/calls/{k}"' in page
    r = owner.post("/calls-transcribe", data={"csrf": csrf(owner, "/calls"), "key": [k, "c.nope.x"], "back": "/calls?days=7"},
                   follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/calls?days=7&msg=1%20call%20queued")
    with SessionLocal() as db:
        assert db.query(Transcript).filter(Transcript.call_id == "call-1").one().segments[0]["src"] == "server"
    page = owner.get("/calls?days=7").text
    assert "without a full transcript" not in page and "Transcribe again" not in page
    r = owner.post("/calls-transcribe", data={"csrf": csrf(owner, "/calls"), "key": k, "back": "https://elsewhere.example/"},
                   follow_redirects=False)
    assert r.headers["location"].startswith(f"/calls/{k}?msg=")  # never sent off the server


def test_queued_calls_run_one_after_another(monkeypatch):
    done = []
    monkeypatch.setattr(asr, "SYNC", False)
    monkeypatch.setattr(asr, "run_job", lambda key, *a: (done.append(key), asr.JOBS.pop(key, None)))
    asr.JOBS.clear()
    for n in range(3):
        assert asr.start_job(f"c.d.{n}", "o", "d", "u", str(n), None)
    for _ in range(100):
        if len(done) == 3:
            break
        time.sleep(0.02)
    assert done == ["c.d.0", "c.d.1", "c.d.2"] and not asr.JOBS

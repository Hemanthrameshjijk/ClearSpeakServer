"""Errors shown with a level, a reason and a fix (Reports, the person report, Overview, Alerts); live listen telling the
supervisor why no sound comes; recordings with both sides in both ears and readable download names."""

import hashlib
import struct
import time
from pathlib import Path

from licsrv.agent2 import policy as pol, problems, wavmix
from licsrv.agent2.models import AgentEvent, AgentFile, AgentLive
from licsrv.db import SessionLocal
from licsrv.models import Device
from test_agent2_web import csrf, setup, web  # noqa: F401  (setup is a fixture)
from test_ui2_overview import seed, srv  # noqa: F401  (srv is a fixture)


def wav(pairs: list[tuple[int, int]], rate: int = 16000, data_size: int | None = None) -> bytes:
    data = b"".join(struct.pack("<hh", a, c) for a, c in pairs)
    n = len(data) if data_size is None else data_size
    return (b"RIFF" + struct.pack("<I", 36 + n) + b"WAVE" + b"fmt " + struct.pack("<IHHIIHH", 16, 1, 2, rate, rate * 4, 4, 16)
            + b"data" + struct.pack("<I", n) + data)


def events(agent, *bodies):
    now = int(time.time() * 1000)
    agent.call("POST", "/v2/agent/events", {"events": [
        {"id": f"e{i}", "seq": i + 1, "type": t, "ts": now - i, "body": b} for i, (t, b) in enumerate(bodies)]})


def test_start_and_stop_notices_are_not_errors():
    assert not problems.counts({"kind": "engine.start", "message": "ClearSpeak 0.3.3 started"})
    assert not problems.counts({"kind": "engine.stop", "message": "ClearSpeak was closed"})
    crash = problems.event({"kind": "crash", "message": "panicked at audio.rs"})
    assert crash["level"] == "bad" and crash["why"] == "panicked at audio.rs" and "Collect logs" in crash["fix"]
    silent = problems.event({"kind": "recording.caller_silent", "message": "no caller sound in 5 min"})
    assert silent["level"] == "warn" and "Call audio" in silent["fix"]
    odd = problems.event({"kind": "something.new", "message": "x"})
    assert odd["level"] == "bad" and odd["title"] == "something.new" and odd["fix"]
    mic = problems.status("the microphone sends no sound (unplugged, muted in Windows, or blocked by privacy settings)", "error")
    assert mic["level"] == "bad" and mic["title"] == "Microphone sends no sound" and "plugged" in mic["fix"]
    assert problems.status("", "attention")["level"] == "warn" and "older than 0.3.4" in problems.status("", "attention")["why"]
    assert problems.status("the pre-shift check your admin asks for is not done yet", "attention")["title"] == "Pre-shift check not done"


def test_reports_count_only_real_errors_and_the_person_report_lists_them(setup):
    world, agent, owner = setup
    events(agent, ("error", {"kind": "engine.start", "message": "ClearSpeak 0.3.3 started"}),
           ("error", {"kind": "engine.stop", "message": "ClearSpeak was closed"}),
           ("error", {"kind": "crash", "message": "panicked at audio.rs"}),
           ("error", {"kind": "recording.caller_silent", "message": "no caller sound in this 4 min recording"}),
           ("call.summary", {"duration_s": 60}))
    row = owner.get("/reports?export=1").text.splitlines()[1].split(",")
    assert row[8:10] == ["1", "1"], "start and stop are not errors; the crash is an error, the silent caller a warning"
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    rep = owner.get("/reports").text
    assert f"/reports/person/{uid}?days=7" in rep and "Max hearing dose" not in rep, "Reports shows no Errors / Max hearing columns; the name opens the agent's information"
    page = owner.get(f"/reports/person/{uid}").text
    assert 'id="errors"' in page and "ClearSpeak crashed" in page and "panicked at audio.rs" in page
    assert "Recording: caller side silent" in page and "Call audio source" in page and 'class="tag warn"' in page
    errs = page.split('id="errors"')[1].split('id="history"')[0]
    assert "ClearSpeak started" not in errs and "/logs?type=error&amp;user=" in errs, "not an error"
    assert "ClearSpeak started" in page.split('id="history"')[1], "but it is in the history"


def test_overview_and_alerts_show_the_reason_and_the_fix(srv):
    ids = seed(srv)
    with SessionLocal() as db:
        live = db.get(AgentLive, ids["chitra"]["dev"])
        live.state = {"state": "error", "problem": "no virtual microphone (cable or driver missing)"}
        now = int(time.time() * 1000)
        for n, body in enumerate(({"kind": "engine.start", "message": "ClearSpeak 0.3.4 started"}, {"kind": "crash", "message": "boom"})):
            db.add(AgentEvent(id=f"x{n}", org_id=srv["org_a"], device_id=ids["chitra"]["dev"], user_id=ids["chitra"]["uid"], seq=900 + n,
                              type="error", ts=now - n, body=body))
        db.commit()
    owner = web(srv, "a@example.com")
    ov = owner.get("/").text
    assert "No virtual microphone" in ov and "Reinstall ClearSpeak" in ov and 'href="/alerts"' in ov
    al = owner.get("/alerts").text
    assert "Reinstall ClearSpeak" in al and "ClearSpeak crashed" in al and "boom" in al and "ClearSpeak 0.3.4 started" not in al


def test_listen_page_says_why_no_sound_comes(setup):
    world, agent, owner = setup
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "in_call": False, "app_version": "0.3.4"})
    sid = owner.post(f"/live/{agent.dev}/listen", data={"csrf": csrf(owner, "/live")}, follow_redirects=False).headers["location"].rsplit("/", 1)[1]
    r = owner.get(f"/listen/{sid}/audio?after=-1")
    assert "Waiting for the PC" in api_unquote(r.headers["X-Status"]) and r.headers["X-Ended"] == "0"
    cmd = next(c for c in agent.call("POST", "/v2/agent/heartbeat", {"app_version": "0.3.4"}).json()["commands"] if c["type"] == "listen.start")
    agent.call("POST", "/v2/agent/command-result", {"id": cmd["id"], "ok": False, "detail": "not in a call"})
    r = owner.get(f"/listen/{sid}/audio?after=-1")
    assert r.headers["X-Ended"] == "1" and "not on a call" in api_unquote(r.headers["X-Status"])

    sid2 = owner.post(f"/live/{agent.dev}/listen", data={"csrf": csrf(owner, "/live")}, follow_redirects=False).headers["location"].rsplit("/", 1)[1]
    assert agent.call("POST", f"/v2/agent/listen/{sid2}?seq=0", b"\x01\x00" * 8, content_type="application/octet-stream").json()["continue"]
    r = owner.get(f"/listen/{sid2}/audio?after=-1")
    assert r.headers["X-Seq"] == "0" and len(r.content) == 16, "the first piece (seq 0) is played too"
    assert not agent.call("POST", f"/v2/agent/listen/{sid2}?seq=1&end=the%20call%20ended", b"", content_type="application/octet-stream").json()["continue"]
    r = owner.get(f"/listen/{sid2}/audio?after=0")
    assert r.headers["X-Ended"] == "1" and "the call ended" in api_unquote(r.headers["X-Status"])
    page = owner.get(f"/listen/{sid2}").text
    assert "Both sides in both ears" in page and "MAX_BEHIND" in page


def api_unquote(s: str) -> str:
    from urllib.parse import unquote

    return unquote(s)


def test_mix_puts_both_sides_in_both_ears(tmp_path):
    src = tmp_path / "c.wav"
    src.write_bytes(wav([(1000, 0), (0, -2000), (30000, 30000), (-30000, -30000)]))
    out = wavmix.mixed(src)
    data = out.read_bytes()
    assert data[:4] == b"RIFF" and struct.unpack("<HH", data[20:24]) == (1, 1), "mono PCM"
    assert struct.unpack("<4h", data[44:]) == (1000, -2000, 32767, -32768), "left + right, clipped"
    cut = tmp_path / "cut.wav"
    cut.write_bytes(wav([(5, 6)] * 10, data_size=0))  # a recording cut short: header says 0 bytes
    assert len(wavmix.mixed(cut).read_bytes()) == 44 + 20
    wavmix.drop(src)
    assert not out.exists()


def test_recording_mixed_download_name_and_missing_file(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        dev = db.get(Device, agent.dev)
        pol.save(db, dev.org_id, "org", dev.org_id, {"settings": {"recording": "always"}}, None)
        db.commit()
    blob = wav([(100, 200)] * 160)
    sha = hashlib.sha256(blob).hexdigest()
    start = int(time.time() * 1000)
    agent.call("POST", f"/v2/agent/recordings?call_id=c9&part=0&parts=1&sha256={sha}&duration_s=1&start={start}", blob,
               content_type="application/octet-stream")
    with SessionLocal() as db:
        f = db.query(AgentFile).filter(AgentFile.kind == "recording").one()
        rid, path = f.id, Path(f.path)
    r = owner.get(f"/recordings/{rid}/audio?mix=1")
    assert r.status_code == 200 and struct.unpack("<h", r.content[44:46])[0] == 300
    r = owner.get(f"/recordings/{rid}/audio?download=1&mix=1")
    assert "_both-ears.wav" in r.headers["content-disposition"] and "c9" in r.headers["content-disposition"]
    assert owner.get(f"/recordings/{rid}/audio?download=1").content == blob, "the original is unchanged"
    path.unlink()
    r = owner.get(f"/recordings/{rid}/audio")
    assert r.status_code == 403 and "no longer on the server" in r.text


def test_mix_is_made_once_when_asked_twice_at_once_and_bad_files_say_so(tmp_path):
    import threading

    import pytest

    src = tmp_path / "long.wav"
    src.write_bytes(wav([(1, 2)] * 200_000))
    outs, errs = [], []

    def go():
        try:
            outs.append(wavmix.mixed(src))
        except Exception as e:  # noqa: BLE001
            errs.append(e)

    ts = [threading.Thread(target=go) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errs and len(set(outs)) == 1 and len(outs[0].read_bytes()) == 44 + 400_000
    assert not list(tmp_path.glob("*.part")), "no temporary file left behind"
    short = tmp_path / "short.wav"
    short.write_bytes(b"RIFF" + struct.pack("<I", 20) + b"WAVE" + b"fmt " + struct.pack("<I", 4) + b"\x01\x00\x02\x00")
    with pytest.raises(ValueError):
        wavmix.mixed(short)

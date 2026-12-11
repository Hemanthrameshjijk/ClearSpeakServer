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

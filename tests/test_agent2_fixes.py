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

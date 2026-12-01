"""ClearSpeak Cloud and on-prem Admin Servers: server activation codes, activation, signed daily check-in, revoke, offline
renewal, and the Admin Server's side (accepting only a chain that leads to its own key, refusing to sign without one)."""

import json
import time
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from conftest import login
from licsrv import keys, service, tokens
from licsrv.cloud import servers
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import Deployment, Org
from licsrv.onprem import link

CODE = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"
PC = {"guid": "11111111-aaaa-bbbb-cccc-000000000001", "bios": "SN-A-0001", "cpu": "BFEBFBFF000906EA"}


def make_onprem(world, org_key="org_a"):
    with SessionLocal() as db:
        org = db.get(Org, world[org_key])
        org.edition, org.token_days, org.cert_days = "onprem", 60, 30
        db.commit()


def server_code(world, org_key="org_a"):
    c = login(world)
    r = c.post(f"/v1/orgs/{world[org_key]}/server-codes")
    assert r.status_code == 201, r.text
    return r.json()["code"]


def activate(world, server, code):
    c = TestClient(world["app"])
    return c.post("/v1/server/activate", json={"code": code, "server_pubkey": tokens.b64e(server.public_key()), "hostname": "srv1", "version": "1.0.0"})


def signed_checkin(world, server, dep_id, ts=None, **extra):
    body = json.dumps({"deployment_id": dep_id, "ts": ts or int(time.time()), "version": "1.0.1", "seats_used": 3, "users": 7, "devices_online": 2,
                       "health": {"os": "Linux"}, **extra}, separators=(",", ":")).encode()
    return TestClient(world["app"]).post("/v1/server/checkin", content=body,
                                         headers={"X-Signature": tokens.b64e(server.sign(body)), "Content-Type": "application/json"})


@pytest.fixture()
def server():
    return keys.generate_provider()


def test_only_staff_make_server_codes_and_only_for_onprem_customers(world):
    c = login(world)
    assert c.post(f"/v1/orgs/{world['org_a']}/server-codes").status_code == 409  # still an Enterprise Cloud customer
    make_onprem(world)
    assert login(world, "a").post(f"/v1/orgs/{world['org_a']}/server-codes").status_code == 403
    assert c.post(f"/v1/orgs/{world['org_a']}/server-codes").status_code == 201


def test_activation_gives_a_certificate_for_the_servers_own_key(world, server):
    make_onprem(world)
    r = activate(world, server, server_code(world))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["status"] == "active" and out["entitlement"]["org_id"] == world["org_a"]
    leaf, last, org_cert = tokens.resolve_chain(out["chain"], world["provider"].public_key())
    assert leaf == server.public_key()
    assert org_cert.org == world["org_a"] and org_cert.tdays == 60 and org_cert.feat == ["accent", "bvc", "nc"]
    assert org_cert.exp - org_cert.iat <= 30 * 86400 + 5
    # A license the server signs under it verifies with the root key, as the app does.
    devs = tokens.parse_device_code(tokens.make_device_code(PC))
    now = int(time.time())
    p = tokens.Payload(lid="l", org=world["org_a"], uid="u", name="Asha", dev=devs, feat=["nc"], iat=now, exp=now + 30 * 86400)
    assert tokens.verify_token(tokens.build_token(p, server.sign, out["chain"]), world["provider"].public_key(), devs, now).name == "Asha"


def test_a_code_works_once(world, server):
    make_onprem(world)
    code = server_code(world)
    assert activate(world, server, code).status_code == 200
    assert activate(world, keys.generate_provider(), code).status_code == 400
    assert activate(world, keys.generate_provider(), "ZZZZ-ZZZZ-ZZZZ").status_code == 400


def test_checkin_renews_and_reports_and_cannot_be_replayed(world, server):
    make_onprem(world)
    dep_id = activate(world, server, server_code(world)).json()["deployment_id"]
    ts = int(time.time()) + 1
    r = signed_checkin(world, server, dep_id, ts)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "active" and r.json()["chain"]
    with SessionLocal() as db:
        d = db.get(Deployment, dep_id)
        assert (d.seats_used, d.users, d.devices_online, d.version) == (3, 7, 2, "1.0.1")
    assert signed_checkin(world, server, dep_id, ts).status_code == 409, "the same request twice"
    assert signed_checkin(world, keys.generate_provider(), dep_id, ts + 5).status_code == 401, "signed by another key"
    assert signed_checkin(world, server, dep_id, ts - 3 * 86400).status_code == 409, "clock far off"


def test_revoked_or_unpaid_server_gets_no_certificate(world, server):
    make_onprem(world)
    dep_id = activate(world, server, server_code(world)).json()["deployment_id"]
    c = login(world)
    assert c.post(f"/v1/deployments/{dep_id}/revoke", json={"reason": "contract ended"}).json()["status"] == "revoked"
    r = signed_checkin(world, server, dep_id, int(time.time()) + 2).json()
    assert r["status"] == "revoked" and "chain" not in r
    assert [d["id"] for d in c.get("/v1/deployments").json()] == [dep_id]
    assert login(world, "a").get("/v1/deployments").status_code == 403


def test_certificate_never_outlives_the_paid_period(world, server):
    from datetime import datetime, timedelta, timezone

    make_onprem(world)
    with SessionLocal() as db:
        db.get(Org, world["org_a"]).paid_until = datetime.now(timezone.utc) + timedelta(days=5)
        db.commit()
    out = activate(world, server, server_code(world)).json()
    _, _, cert = tokens.resolve_chain(out["chain"], world["provider"].public_key())
    assert cert.exp <= time.time() + 5 * 86400 + 5


def test_offline_renewal_by_file(world, server, monkeypatch):
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)
    signer = link.ServerSigner(server, [])
    cloud = TestClient(world["app"])

    def post(url, body, headers=None):
        r = cloud.post(urlsplit(url).path, content=body, headers={"Content-Type": "application/json", **(headers or {})})
        if r.status_code != 200:
            raise link.LinkError(r.json().get("detail", ""))
        return r.json()

    with SessionLocal() as db:
        link.activate(db, signer, server_code(world), "http://127.0.0.1:9", post=post)
        first_exp = signer.cert_exp
        req = link.offline_request(db, signer)
    with SessionLocal() as db:
        time.sleep(1.1)
        answer, dep = servers.offline_answer(db, req, world["org_a"], "1.2.3.4", world["app"].state.keys)
        db.commit()
        with pytest.raises(Exception):
            servers.offline_answer(db, req, world["org_a"], "1.2.3.4", world["app"].state.keys)  # a request works once
        with pytest.raises(Exception):
            servers.offline_answer(db, req, world["org_b"], "1.2.3.4", world["app"].state.keys)  # not another org's server
    with SessionLocal() as db:
        link.offline_import(db, signer, answer)
    assert signer.status == "active" and signer.cert_exp >= first_exp and not signer.problem()


def test_admin_server_accepts_only_a_chain_to_its_own_key(world, server, monkeypatch):
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)
    out = activate(world, keys.generate_provider(), server_code(world)).json()  # a certificate for someone else's key
    signer = link.ServerSigner(server, [])
    with SessionLocal() as db, pytest.raises(link.LinkError, match="another server"):
        link.apply_reply(db, signer, out)
    stranger = keys.generate_provider()
    fake = dict(out, chain=[tokens.build_cert(tokens.Cert(kind="org", key=tokens.b64e(server.public_key()), iat=int(time.time()), exp=int(time.time()) + 86400,
                                                         org=world["org_a"], feat=["nc"], seats=1, tdays=30), stranger.sign)])
    with SessionLocal() as db, pytest.raises(link.LinkError, match="does not check out"):
        link.apply_reply(db, signer, fake)
    assert signer.problem() and not signer.chain


def test_admin_server_signs_only_with_a_valid_certificate(world, server, monkeypatch):
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    signer = link.ServerSigner(server, [])
    with pytest.raises(link.NotActivated):
        signer.sign(b"x")
    make_onprem(world)
    with SessionLocal() as db:
        link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
    assert signer.sign(b"x") and keys.chain_of(signer)
    signer.cert_exp = int(time.time()) - 1
    with pytest.raises(link.NotActivated):
        signer.sign(b"x")
    signer.update(signer.chain, int(time.time()) + 100, "revoked")
    assert "switched this Admin Server off" in signer.problem()


def test_onprem_admin_server_issues_licenses_under_its_certificate(world, server, monkeypatch):
    """Runs the Admin Server app on the same database: the org it syncs is the Cloud's org (same id)."""
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)
    signer = link.ServerSigner(server, [])
    onprem = create_app(signer, mode="onprem")
    try:
        world_onprem = dict(world, app=onprem)
        c = login(world_onprem, "a")
        uid = c.post("/v1/users", json={"name": "Ravi"}).json()["id"]
        r = c.post("/v1/licenses", json={"user_id": uid, "device_code": CODE, "features": ["nc"], "days": 30})
        assert r.status_code == 503 and "not activated" in r.json()["detail"]
        with SessionLocal() as db:
            link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
        r = c.post("/v1/licenses", json={"user_id": uid, "device_code": CODE, "features": ["nc"], "days": 30})
        assert r.status_code == 201, r.text
        tok = c.get(f"/v1/licenses/{r.json()['id']}").json()
        lic = c.get(f"/v1/licenses/{r.json()['id']}/file").text.strip()
        p = tokens.verify_token(lic, world["provider"].public_key(), tokens.parse_device_code(CODE), int(time.time()))
        assert p.oc == signer.chain and tok["status"] == "active"
        assert c.get("/billing", follow_redirects=False).headers["location"] == "/plan"
        assert c.get("/plan").status_code == 200
        assert c.post(f"/v1/orgs/{world['org_a']}/server-codes").status_code == 404, "no Super Admin routes on an Admin Server"
    finally:
        service.issue_guard = None


def test_admin_server_caps_license_length_to_its_certificate(world, server, monkeypatch):
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)  # token_days 60
    signer = link.ServerSigner(server, [])
    onprem = create_app(signer, mode="onprem")
    try:
        with SessionLocal() as db:
            link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
        c = login(dict(world, app=onprem), "a")
        uid = c.post("/v1/users", json={"name": "Ravi"}).json()["id"]
        r = c.post("/v1/licenses", json={"user_id": uid, "device_code": CODE, "features": ["nc"], "days": 200})
        assert r.status_code == 201, r.text
        lic = c.get(f"/v1/licenses/{r.json()['id']}/file").text.strip()
        p = tokens.verify_token(lic, world["provider"].public_key(), tokens.parse_device_code(CODE), int(time.time()))
        assert p.exp - p.iat == 60 * 86400
    finally:
        service.issue_guard = None


def test_cloud_requests_carry_a_named_user_agent(monkeypatch):
    """Cloudflare refuses Python's default User-Agent (error 1010), so the Cloud link must name itself."""
    import urllib.request

    from licsrv.onprem import link as ln

    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"{}"

    def fake(req, timeout=0):
        seen["ua"] = req.get_header("User-agent")
        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake)
    ln._post("https://cloud.invalid/v1/server/checkin", b"{}")
    assert seen["ua"].startswith("ClearSpeak-AdminServer/")

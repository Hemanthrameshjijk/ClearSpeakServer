"""The app activating itself and checking in (online licenses)."""

import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from conftest import login
from licsrv import security, tokens
from licsrv.db import SessionLocal
from licsrv.models import Org
from test_api import CODE, CODE2, PC, PC2, mk_user


class FakePC:
    """What the ClearSpeak app does: keeps its own key, activates with a code, checks in signed."""

    def __init__(self, app, hw=PC):
        self.client = TestClient(app)
        self.key = Ed25519PrivateKey.generate()
        self.hw = hw
        self.device_id = None
        self.ts = int(time.time()) - 100

    @property
    def pub(self) -> str:
        return tokens.b64e(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    def activate(self, code, device_code=None):
        r = self.client.post("/v1/agent/activate", json={"code": code, "device_code": device_code or tokens.make_device_code(self.hw),
                                                         "device_pubkey": self.pub, "app_version": "1.4.0"})
        if r.status_code == 200:
            self.device_id = r.json()["device_id"]
        return r

    def checkin(self, ts=None, key=None, raw=None):
        self.ts = ts if ts is not None else self.ts + 1
        body = raw or json.dumps({"device_id": self.device_id, "ts": self.ts, "app_version": "1.4.1"}, separators=(",", ":")).encode()
        sig = (key or self.key).sign(body)
        return self.client.post("/v1/agent/checkin", content=body, headers={"x-signature": tokens.b64e(sig), "content-type": "application/json"})


def devs(hw):
    return tokens.parse_device_code(tokens.make_device_code(hw))


def make_code(admin_client, user_id, **kw):
    r = admin_client.post("/v1/activation-codes", json={"user_id": user_id, "days": 90, **kw})
    assert r.status_code == 201, r.text
    return r.json()["code"]


def setup(world, who="a"):
    admin = login(world, who)
    user = mk_user(admin)
    return admin, user


def test_activate_gives_a_short_token_for_this_pc(world):
    admin, user = setup(world)
    code = make_code(admin, user["id"])
    pc = FakePC(world["app"])
    r = pc.activate(code)
    assert r.status_code == 200, r.text
    out = r.json()
    now = int(time.time())
    p = tokens.verify_token(out["token"], world["provider"].public_key(), devs(PC), now)
    assert p.exp <= now + 3 * 86400 + 5, "online token lasts the grace days, not the whole license"
    assert p.lend >= now + 89 * 86400, "the real end of the license travels in the token"
    assert p.uid == user["id"]
    # The code is used up.
    assert FakePC(world["app"], PC2).activate(code).status_code == 400


def test_code_is_typed_any_way(world):
    admin, user = setup(world)
    code = make_code(admin, user["id"])
    assert FakePC(world["app"]).activate(" " + code.replace("-", "").lower() + " ").status_code == 200


def test_bad_codes_count_towards_the_network_block(world):
    pc = FakePC(world["app"])
    for _ in range(20):
        assert pc.activate("AAAA-BBBB-CCCC").status_code == 400
    assert pc.activate("AAAA-BBBB-CCCC").status_code == 429


def test_expired_code_is_refused(world):
    admin, user = setup(world)
    code = make_code(admin, user["id"], valid_hours=1)
    from licsrv.models import ActivationCode
    from datetime import datetime, timedelta, timezone
    with SessionLocal() as db:
        for row in db.query(ActivationCode):
            row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert FakePC(world["app"]).activate(code).status_code == 400


def test_failed_activation_leaves_the_code_unused(world):
    admin, user = setup(world)
    code = make_code(admin, user["id"])
    pc = FakePC(world["app"])
    assert pc.activate(code, device_code="not-a-code").status_code == 422
    assert pc.activate(code).status_code == 200, "a bad Device Code did not burn the code"


def test_checkin_renews_the_token(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    first = pc.activate(make_code(admin, user["id"])).json()["token"]
    r = pc.checkin()
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["status"] == "active" and out["token"] and out["checkin_hours"] == 6
    p = tokens.verify_token(out["token"], world["provider"].public_key(), devs(PC), int(time.time()))
    assert p.lid == tokens.verify_token(first, world["provider"].public_key(), devs(PC), int(time.time())).lid
    lst = admin.get("/v1/devices").json()
    assert len(lst) == 1 and lst[0]["online"] and lst[0]["app_version"] == "1.4.1"


def test_checkin_must_be_signed_by_the_pc(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    pc.activate(make_code(admin, user["id"]))
    assert pc.checkin(key=Ed25519PrivateKey.generate()).status_code == 401
    good = pc.checkin()
    assert good.status_code == 200


def test_recorded_checkin_cannot_be_replayed(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    pc.activate(make_code(admin, user["id"]))
    assert pc.checkin(ts=pc.ts + 10).status_code == 200
    assert pc.checkin(ts=pc.ts).status_code == 409, "same timestamp again"
    assert pc.checkin(ts=pc.ts - 5).status_code == 409, "older timestamp"


def test_wrong_clock_is_refused(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    pc.activate(make_code(admin, user["id"]))
    r = pc.checkin(ts=int(time.time()) + 3 * 86400)
    assert r.status_code == 409 and "clock" in r.json()["detail"]


def test_revoke_stops_the_pc_at_its_next_checkin(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    pc.activate(make_code(admin, user["id"]))
    dev_id = admin.get("/v1/devices").json()[0]["id"]
    assert admin.post(f"/v1/devices/{dev_id}/revoke", json={"reason": "left the company"}).status_code == 200
    out = pc.checkin().json()
    assert out["status"] == "revoked" and "token" not in out
    assert admin.get("/v1/licenses").json()[0]["status"] == "revoked", "the seat is freed"


def test_license_revoked_by_hand_also_stops_the_pc(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    lid = pc.activate(make_code(admin, user["id"])).json()["license_id"]
    admin.post(f"/v1/licenses/{lid}/revoke", json={"reason": "x"})
    assert pc.checkin().json()["status"] == "revoked"


def test_checkin_follows_a_renewal_made_by_hand(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    lid = pc.activate(make_code(admin, user["id"], days=30)).json()["license_id"]
    new = admin.post(f"/v1/licenses/{lid}/renew", json={"days": 200}).json()
    out = pc.checkin().json()
    assert out["status"] == "active"
    p = tokens.verify_token(out["token"], world["provider"].public_key(), devs(PC), int(time.time()))
    assert p.lid == new["id"] and p.lend >= int(time.time()) + 199 * 86400


def test_license_moved_to_another_pc(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    lid = pc.activate(make_code(admin, user["id"])).json()["license_id"]
    admin.post(f"/v1/licenses/{lid}/replace-device", json={"device_code": CODE2})
    assert pc.checkin().json()["status"] == "moved"


def test_suspended_org_gets_no_token(world):
    admin, user = setup(world)
    pc = FakePC(world["app"])
    pc.activate(make_code(admin, user["id"]))
    with SessionLocal() as db:
        db.get(Org, world["org_a"]).status = "suspended"
        db.commit()
    out = pc.checkin().json()
    assert out["status"] == "suspended" and "token" not in out


def test_grace_days_set_the_token_length(world):
    admin, user = setup(world)
    assert admin.put(f"/v1/orgs/{world['org_a']}/agent-settings", json={"grace_days": 7}).status_code == 200
    assert admin.put(f"/v1/orgs/{world['org_a']}/agent-settings", json={"grace_days": 90}).status_code == 422
    pc = FakePC(world["app"])
    tok = pc.activate(make_code(admin, user["id"])).json()["token"]
    p = tokens.verify_token(tok, world["provider"].public_key(), devs(PC), int(time.time()))
    assert 6 * 86400 < p.exp - p.iat <= 7 * 86400


def test_codes_respect_seats(world):
    admin, user = setup(world)
    with SessionLocal() as db:
        db.get(Org, world["org_a"]).seats = 1
        db.commit()
    code1, code2 = make_code(admin, user["id"]), make_code(admin, user["id"])
    assert FakePC(world["app"]).activate(code1).status_code == 200
    assert FakePC(world["app"], PC2).activate(code2).status_code == 402, "no seat left"
    assert admin.post("/v1/activation-codes", json={"user_id": user["id"]}).status_code == 402, "the admin is told up front"


def test_org_admins_only_see_their_own(world):
    admin_a, user = setup(world, "a")
    FakePC(world["app"]).activate(make_code(admin_a, user["id"]))
    admin_b = login(world, "b")
    assert admin_b.get("/v1/devices").json() == []
    dev_id = admin_a.get("/v1/devices").json()[0]["id"]
    assert admin_b.post(f"/v1/devices/{dev_id}/revoke", json={}).status_code == 403
    assert admin_b.post("/v1/activation-codes", json={"user_id": user["id"]}).status_code == 403
    assert len(login(world, "super").get("/v1/devices").json()) == 1


def test_client_ip_from_a_trusted_proxy_only():
    class Req:
        def __init__(self, peer, headers):
            self.client = type("C", (), {"host": peer})
            self.headers = headers

    assert security.client_ip(Req("127.0.0.1", {"cf-connecting-ip": "203.0.113.9"})) == "203.0.113.9"
    assert security.client_ip(Req("127.0.0.1", {"x-forwarded-for": "10.0.0.1, 198.51.100.7"})) == "198.51.100.7"
    assert security.client_ip(Req("198.51.100.20", {"cf-connecting-ip": "1.2.3.4"})) == "198.51.100.20", "anyone else cannot pretend"
    assert security.client_ip(Req("127.0.0.1", {})) == "127.0.0.1"


def test_portal_pages_activate_and_revoke(world):
    import re
    from test_web import csrf_of, web_login

    c = web_login(world, "a")
    csrf = csrf_of(c, "/activate")
    r = c.post("/activate", data={"csrf": csrf, "new_name": "Ravi K", "days": "60", "features": ["nc", "accent"], "valid_hours": "24"})
    assert r.status_code == 200, r.text
    code = re.search(r'id="code"[^>]*value="([A-Z0-9-]+)"', r.text).group(1)
    pc = FakePC(world["app"])
    assert pc.activate(code).status_code == 200
    assert pc.checkin().json()["status"] == "active"
    page = c.get("/devices").text
    assert "Ravi K" in page and "Online" in page
    # Owner sets the rules and a message; the PC gets the message.
    r = c.post(f"/orgs/{world['org_a']}/agent-settings", data={"csrf": csrf, "grace_days": "5", "message": "Update ClearSpeak by Friday"})
    assert r.status_code == 303
    assert pc.checkin().json()["message"] == "Update ClearSpeak by Friday"
    dev_id = re.search(r'/devices/([0-9a-f-]{36})/revoke', page).group(1)
    assert c.post(f"/devices/{dev_id}/revoke", data={"csrf": csrf, "reason": "left"}).status_code == 303
    assert pc.checkin().json()["status"] == "revoked"
    assert "Revoked" in c.get("/devices?show=revoked").text


def test_portal_bad_activation_request_shows_the_error(world):
    from test_web import csrf_of, web_login

    c = web_login(world, "a")
    r = c.post("/activate", data={"csrf": csrf_of(c, "/activate"), "days": "60", "features": ["nc"]})
    assert r.status_code == 303 and "error=" in r.headers["location"]


def test_super_admin_sets_rules_on_the_org_page(world):
    from test_web import csrf_of, web_login

    c = web_login(world, "super")
    csrf = csrf_of(c, f"/orgs/{world['org_b']}")
    assert c.post(f"/orgs/{world['org_b']}/agent-settings", data={"csrf": csrf, "grace_days": "10", "message": ""}).status_code == 303
    with SessionLocal() as db:
        assert db.get(Org, world["org_b"]).grace_days == 10

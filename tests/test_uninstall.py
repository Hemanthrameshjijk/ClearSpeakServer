"""Uninstalling ClearSpeak from a PC frees its seat: the PC and the person move to Deactivated with all their data, and
installing again with the installer's token brings them back."""

import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from licsrv import service, tokens
from licsrv.agent2.auth import signing_string
from licsrv.agent2.models import AgentEvent
from licsrv.db import SessionLocal
from licsrv.models import Device, License
from test_agent2 import Agent, make_token
from test_ui2_calls import srv  # noqa: F401  (srv is a fixture: the on-prem Admin Server)

PASSWORD = "correct horse battery"


def owner(app):
    c = TestClient(app)
    c.post("/login", data={"email": "a@example.com", "password": PASSWORD})
    return c


def test_uninstall_frees_the_seat_keeps_the_data_and_a_reinstall_comes_back(srv):  # noqa: F811
    app, org = srv["app"], srv["org_a"]
    tok = make_token(srv)
    pc = Agent(app)
    assert pc.enrol(tok, person_name="Ravi Kumar").status_code == 200
    assert pc.call("POST", "/v2/agent/events", {"events": [{"id": "e1", "seq": 1, "type": "call.summary", "ts": int(time.time() * 1000) - 5000,
                                                            "body": {"call_id": "k1", "duration_s": 300}}]}).status_code == 200
    with SessionLocal() as db:
        used = service.seats_used(db, org)
        uid = db.get(Device, pc.dev).user_id

    # Only the PC's own key can say it was uninstalled.
    ts = int(time.time() * 1000)
    sig = Ed25519PrivateKey.generate().sign(signing_string("POST", "/v2/agent/uninstalled", ts, b"{}"))
    forged = pc.c.post("/v2/agent/uninstalled", content=b"{}", headers={"X-Device-Id": pc.dev, "X-Timestamp": str(ts),
                                                                          "X-Signature": tokens.b64e(sig)})
    assert forged.status_code == 401

    web = owner(app)
    assert "Ravi Kumar" in web.get("/agents").text
    assert pc.call("POST", "/v2/agent/uninstalled", {}).json() == {"ok": True}
    with SessionLocal() as db:
        assert db.get(Device, pc.dev).status == "uninstalled"
        lic = db.query(License).filter(License.user_id == uid).one()
        assert lic.status == "revoked" and "uninstalled" in lic.revoked_reason
        assert service.seats_used(db, org) == used - 1, "the seat is free"
        assert db.query(AgentEvent).filter(AgentEvent.user_id == uid, AgentEvent.type == "call.summary").count() == 1, "data kept"
    assert pc.call("POST", "/v2/agent/heartbeat", {}).status_code == 401, "the PC's key no longer works"
    assert pc.call("POST", "/v2/agent/uninstalled", {}).status_code == 401, "a second try changes nothing"

    people, gone = web.get("/agents").text, web.get("/agents?tab=deactivated").text
    assert "Ravi Kumar" not in people and "Ravi Kumar" in gone and "Uninstalled" in gone and "seats are free" in gone
    assert "Deactivated<b>1</b>" in people
    assert "ClearSpeak was uninstalled from this PC" in web.get(f"/technical/{uid}?days=7").text, "in the PC history"
    assert "Ravi Kumar" in web.get("/reports?days=7").text, "the calls still count in Reports"

    # Installing again with the same token and name: the same person, active again, with their history.
    again = Agent(app)
    assert again.enrol(tok, person_name="Ravi Kumar").status_code == 200
    with SessionLocal() as db:
        assert db.get(Device, again.dev).user_id == uid
        assert service.seats_used(db, org) == used
    assert "Ravi Kumar" in web.get("/agents").text and "Ravi Kumar" not in web.get("/agents?tab=deactivated").text


def test_an_admin_revoke_is_not_an_uninstall(srv):  # noqa: F811
    """A license the admin revoked keeps the person off the Deactivated list, and the same installer cannot bring them back."""
    tok = make_token(srv)
    pc = Agent(srv["app"])
    assert pc.enrol(tok, person_name="Asha Rao").status_code == 200
    with SessionLocal() as db:
        lic = db.query(License).filter(License.status == "active").one()
        lic.status, lic.revoked_reason = "revoked", "revoked by admin"
        db.commit()
    assert "Asha Rao" not in owner(srv["app"]).get("/agents?tab=deactivated").text
    assert Agent(srv["app"]).enrol(tok, person_name="Asha Rao").status_code == 403


def test_the_admin_can_mark_a_pc_uninstalled(srv):  # noqa: F811
    """For a PC removed before ClearSpeak 3.7.2 (its uninstaller does not tell the server): Manage > ClearSpeak was uninstalled."""
    import re

    tok = make_token(srv)
    pc = Agent(srv["app"])
    assert pc.enrol(tok, person_name="Meena S").status_code == 200
    web = owner(srv["app"])
    page = web.get("/agents").text
    assert f"/devices/{pc.dev}/uninstalled" in page
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = web.post(f"/devices/{pc.dev}/uninstalled", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and "deactivated" in r.headers["location"]
    with SessionLocal() as db:
        assert db.get(Device, pc.dev).status == "uninstalled"
    assert "Meena S" in web.get("/agents?tab=deactivated").text
    assert Agent(srv["app"]).enrol(tok, person_name="Meena S").status_code == 200, "the installer brings them back"


def test_technical_lists_errors_and_warnings_per_agent(srv):  # noqa: F811
    """Errors and warnings moved from Reports to Technical: a column on the agents list, last 7 days."""
    import re

    pc = Agent(srv["app"])
    assert pc.enrol(make_token(srv), person_name="Kiran P").status_code == 200
    now = int(time.time() * 1000)
    assert pc.call("POST", "/v2/agent/events", {"events": [{"id": "x1", "seq": 1, "type": "error", "ts": now - 2000,
                                                            "body": {"kind": "crash", "message": "boom"}}]}).status_code == 200
    with SessionLocal() as db:
        uid = db.get(Device, pc.dev).user_id
    web = owner(srv["app"])
    page = web.get("/technical").text
    assert "Errors / warnings</th>" in page and re.search(rf'/technical/{uid}/errors\?days=7"[^>]*><span class="tag bad">1 error<', page)
    assert "Errors / warnings</th>" not in web.get("/reports").text


def test_keep_me_signed_in_lasts_longer_than_a_normal_sign_in(srv, monkeypatch):  # noqa: F811
    """The sign-in page's "Keep me signed in on this device": 30 days instead of the usual hours."""
    from licsrv import security
    from licsrv.config import settings

    c = TestClient(srv["app"])
    page = c.get("/login").text
    assert "Welcome back" in page and 'name="remember"' in page and "Forgot password?" in page
    r1 = c.post("/login", data={"email": "a@example.com", "password": PASSWORD}, follow_redirects=False)
    assert f"Max-Age={settings.session_hours * 3600}" in r1.headers["set-cookie"]
    r2 = TestClient(srv["app"]).post("/login", data={"email": "a@example.com", "password": PASSWORD, "remember": "1"}, follow_redirects=False)
    assert f"Max-Age={settings.remember_days * 86400}" in r2.headers["set-cookie"]
    plain, kept = r1.cookies.get(security.COOKIE), r2.cookies.get(security.COOKIE)
    assert security.read_session(kept).get("r") == 1 and "r" not in security.read_session(plain)
    monkeypatch.setattr(settings, "session_hours", 0)  # every normal session is now too old
    assert security.read_session(kept) is not None, "kept: still signed in"
    assert security.read_session(plain) is None, "not kept: ended"

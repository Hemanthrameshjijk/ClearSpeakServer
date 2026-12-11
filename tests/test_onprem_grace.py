"""An Admin Server whose certificate ends (the plan ended, or no Cloud check-in for too long): its agents keep working for
CERT_GRACE_DAYS, the rules and heartbeat keep working, and the screen says why it ended and when the agents stop."""

import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from licsrv import agent_api, tokens
from licsrv.agent2 import api, policy as pol
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.models import Org
from licsrv.onprem import link

from test_agent2 import agent  # noqa: F401 - the `agent` fixture
from test_onprem import CODE, activate, make_onprem, server, server_code  # noqa: F401 - `server` fixture

DAY = 86400


def test_the_screen_says_why_the_certificate_ended_and_when_agents_stop(server):  # noqa: F811
    now = int(time.time())
    s = link.ServerSigner(server, ["chain"], now - DAY, "active", paid_until=now + 300 * DAY, checked_at=now - 31 * DAY)
    p = s.problem()
    assert "has not reached ClearSpeak Cloud since" in p and "Agents keep working until" in p
    assert link._day(now - DAY + 14 * DAY) in p and "on the licenses they have" not in p
    s.paid_until = now - DAY
    assert s.problem().startswith("The plan ended on")
    s.cert_exp = now - 15 * DAY
    assert "Agents have stopped" in s.problem()
    s.update(["chain"], now + 3 * DAY, "active", paid_until=now + 3 * DAY)
    assert not s.problem() and "the plan ends on" in s.warning() and "agents stop on" in s.warning()
    s.update(["chain"], now + 30 * DAY, "active", paid_until=now + 300 * DAY)
    assert s.warning() == ""


def test_rules_and_updates_are_signed_in_the_grace_days_only(server):  # noqa: F811
    now = int(time.time())
    s = link.ServerSigner(server, ["chain"], now - DAY, "active")
    assert s.sign_for_agents(b"x")
    try:
        s.sign(b"x")
        raise AssertionError("no licence after the certificate ended")
    except link.NotActivated:
        pass
    s.cert_exp = now - 15 * DAY
    try:
        s.sign_for_agents(b"x")
        raise AssertionError("not after the grace days")
    except link.NotActivated:
        pass
    s.update(["chain"], now + DAY, "revoked")
    try:
        s.sign_for_agents(b"x")
        raise AssertionError("not when ClearSpeak switched the server off")
    except link.NotActivated:
        pass


def test_last_tokens_before_the_certificate_ends_last_through_the_grace_days(world, server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)  # token_days 60, cert_days 30
    with SessionLocal() as db:
        db.get(Org, world["org_a"]).paid_until = datetime.now(timezone.utc) + timedelta(days=1)  # the certificate ends tomorrow
        db.commit()
    signer = link.ServerSigner(server, [])
    with SessionLocal() as db:
        link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
        org = db.get(Org, world["org_a"])
        devs = tokens.parse_device_code(CODE)
        now = int(time.time())
        lic = SimpleNamespace(id="lic-1", org_id=org.id, user_id="u-1", devices=devs, features=["nc"],
                              expires_at=datetime.now(timezone.utc) + timedelta(days=60))
        user = SimpleNamespace(name="Test Agent", email="")
        tok = agent_api.short_token(lic, user, org, signer, now)
    root = world["provider"].public_key()
    end = signer.cert_exp
    assert tokens.verify_token(tok, root, devs, end + 13 * DAY).lid == "lic-1", "works 13 days after the certificate ended"
    try:
        tokens.verify_token(tok, root, devs, end + 15 * DAY)
        raise AssertionError("stops after the grace days")
    except tokens.TokenError as e:
        assert "expired" in str(e)
    # With a certificate far from its end, tokens last the organisation's grace days as before.
    signer.cert_exp = now + 30 * DAY
    with SessionLocal() as db:
        org = db.get(Org, world["org_a"])
        p = tokens.verify_token(agent_api.short_token(lic, user, org, signer, now), root, devs, now)
        assert p.exp - p.iat == org.grace_days * DAY


def test_rules_and_heartbeat_work_after_the_certificate_ended(world, agent, tmp_path, monkeypatch):  # noqa: F811
    from test_agent2_fixes import add_release

    add_release(agent.dev, tmp_path, version="9.0.0")
    now = int(time.time())
    s = link.ServerSigner(world["app"].state.keys, ["chain"], now - DAY, "active")
    monkeypatch.setattr(world["app"].state, "keys", s)
    r = agent.call("POST", "/v2/agent/policy", {})
    assert r.status_code == 200, r.text
    assert pol.verify(r.json()["policy"], world["provider"].public_key())["dev"] == agent.dev
    assert agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["update"]["version"] == "9.0.0"
    s.cert_exp = now - 15 * DAY
    assert agent.call("POST", "/v2/agent/policy", {}).status_code == 503
    hb = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"})
    assert hb.status_code == 200 and hb.json()["update"] is None
    assert api.ForAgents(world["provider"]).sign(b"x"), "the Cloud's own key signs as before"

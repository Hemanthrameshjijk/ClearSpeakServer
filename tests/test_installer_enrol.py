"""The ClearSpeak MSI installer's screens (check the server and enrol token, check the person's name), enrolment with
the chosen person, and unlimited seats on an on-prem Admin Server."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from conftest import login
from licsrv import security, service
from licsrv.agent2.models import EnrollToken, Team, WindowsLogin
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import Device, License, Org, User
from licsrv.onprem import link
from test_agent2 import CODE, Agent, make_token
from test_onprem import activate, make_onprem, server_code


@pytest.fixture(autouse=True)
def files(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)


def add_person(world, name, org="org_a", active=True):
    with SessionLocal() as db:
        u = User(org_id=world[org], name=name, active=active)
        db.add(u)
        db.commit()
        return u.id


def failures():
    return sum(len(v) for v in security._ip_failures.values())


def uses(text):
    from licsrv.agent2 import api

    with SessionLocal() as db:
        return db.query(EnrollToken).filter(EnrollToken.token_hash == api.hash_token(text)).one().uses


# ---- 1. POST /v2/agent/enrol/check -----------------------------------------------------------------------------------
def test_check_names_the_organisation_and_team_and_changes_nothing(world):
    c = TestClient(world["app"])
    tok = make_token(world)
    assert c.post("/v2/agent/enrol/check", json={"enroll_token": tok}).json() == {"ok": True, "org": "Org A", "team": ""}
    with SessionLocal() as db:
        team = Team(org_id=world["org_a"], name="Night shift")
        db.add(team)
        db.commit()
        tid = team.id
    tok2 = make_token(world, team_id=tid, max_uses=3)
    assert c.post("/v2/agent/enrol/check", json={"enroll_token": tok2}).json() == {"ok": True, "org": "Org A", "team": "Night shift"}
    assert uses(tok2) == 0 and failures() == 0


def test_check_refuses_revoked_expired_used_up_and_unknown_tokens(world):
    c = TestClient(world["app"])
    past = datetime.now(timezone.utc) - timedelta(days=1)
    for tok in ("CSE1-nope", make_token(world, revoked=True), make_token(world, expires_at=past)):
        before = failures()
        r = c.post("/v2/agent/enrol/check", json={"enroll_token": tok})
        assert r.status_code == 400 and "not valid any more" in r.json()["detail"]
        assert failures() == before + 1, "a wrong token counts against the network"
    used = make_token(world, max_uses=1)
    assert Agent(world["app"]).enrol(used).status_code == 200
    r = c.post("/v2/agent/enrol/check", json={"enroll_token": used})
    assert r.status_code == 409 and "used on as many PCs as allowed" in r.json()["detail"]


def test_check_is_blocked_after_too_many_wrong_tokens(world, monkeypatch):
    monkeypatch.setattr(settings, "max_failed_logins_per_ip", 2)
    c = TestClient(world["app"])
    for _ in range(2):
        assert c.post("/v2/agent/enrol/check", json={"enroll_token": "CSE1-nope"}).status_code == 400
    assert c.post("/v2/agent/enrol/check", json={"enroll_token": make_token(world)}).status_code == 429


# ---- 2. POST /v2/agent/enrol/person ----------------------------------------------------------------------------------
def test_person_existing_new_and_ambiguous(world):
    c = TestClient(world["app"])
    tok = make_token(world)
    add_person(world, "Asha Kumar")
    add_person(world, "Ravi  Shah", active=False)
    add_person(world, "Priya")
    add_person(world, "PRIYA")
    add_person(world, "Someone Else", org="org_b")

    def ask(name):
        r = c.post("/v2/agent/enrol/person", json={"enroll_token": tok, "name": name})
        assert r.status_code == 200, r.text
        return r.json()

    assert ask("  asha   KUMAR ") == {"status": "existing", "name": "Asha Kumar", "active": True}
    assert ask("ravi shah") == {"status": "existing", "name": "Ravi  Shah", "active": False}
    assert ask(" New   Person ") == {"status": "new", "name": "New Person"}
    assert ask("priya") == {"status": "ambiguous", "name": "priya"}
    assert ask("someone else") == {"status": "new", "name": "someone else"}, "people of another organisation are not seen"
    with SessionLocal() as db:
        assert db.query(User).count() == 5


def test_person_refuses_bad_names_and_bad_tokens(world):
    c = TestClient(world["app"])
    tok = make_token(world)
    for name in ("", "   ", "x" * 201):
        r = c.post("/v2/agent/enrol/person", json={"enroll_token": tok, "name": name})
        assert r.status_code == 422 and isinstance(r.json()["detail"], str)
    assert c.post("/v2/agent/enrol/person", json={"enroll_token": tok, "name": "x" * 200}).json()["status"] == "new"
    before = failures()
    r = c.post("/v2/agent/enrol/person", json={"enroll_token": "CSE1-nope", "name": "Asha"})
    assert r.status_code == 400 and failures() == before + 1


# ---- 3. enrol with person_name ---------------------------------------------------------------------------------------
def test_enrol_with_an_existing_person_reuses_them_and_links_the_windows_login(world):
    uid = add_person(world, "Asha Kumar")
    a = Agent(world["app"])
    assert a.enrol(make_token(world), person_name=" asha  kumar", windows_user="ACME\\asha").status_code == 200
    with SessionLocal() as db:
        assert db.get(Device, a.dev).user_id == uid
        assert db.query(User).count() == 1, "no new person"
        assert db.get(WindowsLogin, (world["org_a"], "acme\\asha")).user_id == uid


def test_enrol_with_a_new_person_makes_them(world):
    a = Agent(world["app"])
    assert a.enrol(make_token(world), person_name="  Meena   Iyer ", user_email="Meena@Acme.com", user_name="ignored").status_code == 200
    with SessionLocal() as db:
        u = db.get(User, db.get(Device, a.dev).user_id)
        assert (u.name, u.email) == ("Meena Iyer", "meena@acme.com")


def test_enrol_with_a_name_shared_by_several_people_is_refused(world):
    add_person(world, "Priya")
    add_person(world, "priya")
    tok = make_token(world, max_uses=1)
    r = Agent(world["app"]).enrol(tok, person_name="PRIYA")
    assert r.status_code == 409 and r.json()["detail"] == "Several people are called PRIYA. Ask your admin which one is you, or add your surname."
    assert uses(tok) == 0, "a refused enrolment does not use up the installer"
    with SessionLocal() as db:
        assert db.query(User).count() == 2 and db.query(License).count() == 0


def test_the_name_decides_before_the_windows_login(world):
    """A Windows login already linked to someone else stays linked to them; the typed name picks the person."""
    first = Agent(world["app"])
    assert first.enrol(make_token(world)).status_code == 200  # ACME\ravi -> person "ravi"
    asha = add_person(world, "Asha")
    b = Agent(world["app"])
    assert b.enrol(make_token(world), person_name="asha").status_code == 200
    with SessionLocal() as db:
        assert db.get(Device, b.dev).user_id == asha
        assert db.get(User, db.get(WindowsLogin, (world["org_a"], "acme\\ravi")).user_id).name == "ravi"


def test_enrol_with_a_switched_off_person_is_refused(world):
    add_person(world, "Asha", active=False)
    r = Agent(world["app"]).enrol(make_token(world), person_name="Asha")
    assert r.status_code == 403 and "switched off" in r.json()["detail"]


def test_enrol_without_person_name_is_unchanged(world):
    add_person(world, "ravi")  # same name as the Windows user, but not linked: today's rule makes a new person
    a = Agent(world["app"])
    assert a.enrol(make_token(world), person_name="   ").status_code == 200
    with SessionLocal() as db:
        assert db.query(User).filter(User.name == "ravi").count() == 2
        assert db.get(WindowsLogin, (world["org_a"], "acme\\ravi")).user_id == db.get(Device, a.dev).user_id


# ---- 4. unlimited seats ----------------------------------------------------------------------------------------------
def fill_seats(world):
    with SessionLocal() as db:
        org = db.get(Org, world["org_a"])
        org.seats = service.seats_used(db, org.id)
        db.commit()


@pytest.fixture()
def onprem(world, monkeypatch):
    """An activated Admin Server on the same database (org A), its seats all in use."""
    from licsrv import keys

    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    make_onprem(world)
    server = keys.generate_provider()
    signer = link.ServerSigner(server, [])
    app = create_app(signer, mode="onprem")
    with SessionLocal() as db:
        link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
    fill_seats(world)
    yield dict(world, app=app)
    service.issue_guard, service.mode = None, "cloud"


def test_onprem_unlimited_seats_issues_beyond_the_seats(onprem, monkeypatch):
    monkeypatch.setattr(settings, "unlimited_seats", True)
    c = login(onprem, "a")
    uid = c.post("/v1/users", json={"name": "Ravi"}).json()["id"]
    r = c.post("/v1/licenses", json={"user_id": uid, "device_code": CODE, "features": ["nc"], "days": 30})
    assert r.status_code == 201, r.text
    assert c.post("/v1/activation-codes", json={"user_id": uid, "features": ["nc"], "days": 30}).status_code == 201
    assert Agent(onprem["app"]).enrol(make_token(onprem), windows_user="ACME\\x").status_code == 200
    with SessionLocal() as db:
        org = db.get(Org, onprem["org_a"])
        assert service.seats_used(db, org.id) > org.seats
    page = c.get("/").text
    assert "Unlimited" in page
    assert "Unlimited" in c.get("/plan").text


def test_onprem_without_unlimited_seats_refuses_as_today(onprem):
    assert settings.unlimited_seats is False
    c = login(onprem, "a")
    uid = c.post("/v1/users", json={"name": "Ravi"}).json()["id"]
    r = c.post("/v1/licenses", json={"user_id": uid, "device_code": CODE, "features": ["nc"], "days": 30})
    assert r.status_code == 402 and "seats are in use" in r.json()["detail"]
    r = Agent(onprem["app"]).enrol(make_token(onprem), windows_user="ACME\\x")
    assert r.status_code == 402 and "seat" in r.text
    assert "Unlimited" not in c.get("/").text


def test_cloud_ignores_unlimited_seats(world, monkeypatch):
    monkeypatch.setattr(settings, "unlimited_seats", True)
    fill_seats(world)
    c = login(world, "a")
    uid = c.post("/v1/users", json={"name": "Ravi"}).json()["id"]
    r = c.post("/v1/licenses", json={"user_id": uid, "device_code": CODE, "features": ["nc"], "days": 30})
    assert r.status_code == 402
    assert Agent(world["app"]).enrol(make_token(world), windows_user="ACME\\x").status_code == 402
    assert "Unlimited" not in c.get("/").text

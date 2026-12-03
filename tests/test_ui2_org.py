"""Admin Server pages: Admins and teams, Settings, Server, Plan and licence, Audit log. Who may open them, that the team and
admin actions still work under the same rules, and that the Cloud's audit page still renders."""

import re

import pytest
from fastapi.testclient import TestClient

from conftest import PASSWORD
from licsrv import keys, security, service
from licsrv.agent2.models import AdminScope, Team
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import AdminUser, AuditLog, Org, User
from licsrv.onprem import link
from test_onprem import activate, make_onprem, server_code


def web(app, email):
    c = TestClient(app)
    r = c.post("/login", data={"email": email, "password": PASSWORD}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return c


def csrf(c, path="/settings"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def add_signin(world, role, email=None, teams=(), rights=()):
    with SessionLocal() as db:
        a = AdminUser(org_id=world["org_a"], email=email or f"{role}@example.com", name=f"{role.title()} Person", role=role,
                      password_hash=security.hash_password(PASSWORD), totp_secret=security.new_totp_secret(), totp_enabled=False)
        db.add(a)
        db.flush()
        db.add(AdminScope(admin_id=a.id, team_ids=list(teams), rights=list(rights)))
        db.commit()
        return a.id


@pytest.fixture()
def onprem(world, monkeypatch, tmp_path):
    """An activated Admin Server on the same database (org A)."""
    monkeypatch.setattr(settings, "expected_public_key", world["provider"].public_key().hex())
    monkeypatch.setattr(settings, "data_dir", tmp_path / "files")
    make_onprem(world)
    server = keys.generate_provider()
    signer = link.ServerSigner(server, [])
    app = create_app(signer, mode="onprem")
    with SessionLocal() as db:
        link.apply_reply(db, signer, activate(world, server, server_code(world)).json())
        db.get(AdminUser, db.query(AdminUser).filter(AdminUser.email == "a@example.com").one().id).name = "Anitha D"
        db.commit()
    yield dict(world, app=app)
    service.issue_guard, service.mode = None, "cloud"


def test_pages_open_for_the_roles_that_may_see_them(onprem):
    app = onprem["app"]
    owner = web(app, "a@example.com")
    for path, text in (("/teams", "Admins and teams"), ("/settings", "Agents' PCs"), ("/settings?tab=account", "Change password"),
                       ("/settings?tab=data", "Kept for"), ("/server", "Clean-up worker"), ("/plan", "Check in now"), ("/audit", "Audit log")):
        r = owner.get(path)
        assert r.status_code == 200 and text in r.text, path
    add_signin(onprem, "admin")
    adm = web(app, "admin@example.com")
    for path in ("/teams", "/settings", "/server"):
        assert adm.get(path).status_code == 200, path
    assert adm.get("/plan").status_code == 403 and adm.get("/audit").status_code == 403
    for role in ("supervisor", "auditor"):
        add_signin(onprem, role)
        c = web(app, f"{role}@example.com")
        r = c.get("/settings")
        assert r.status_code == 200 and "Change password" in r.text and "Agents' PCs" not in r.text, role
        assert c.get("/settings?tab=general").status_code == 200 and "Agents' PCs" not in c.get("/settings?tab=general").text
        for path in ("/server", "/teams", "/plan", "/audit"):
            assert c.get(path, follow_redirects=False).status_code in (303, 403), (role, path)
    assert TestClient(app).get("/settings", follow_redirects=False).headers["location"] == "/login"


def test_team_and_security_lead_to_the_new_pages_on_an_admin_server(onprem):
    owner = web(onprem["app"], "a@example.com")
    r = owner.get("/team?msg=Hi", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/teams?msg=Hi")
    assert owner.get("/security", follow_redirects=False).headers["location"].startswith("/settings?tab=account")
    add_signin(onprem, "admin")
    assert web(onprem["app"], "admin@example.com").get("/team", follow_redirects=False).status_code == 403, "still the owner's"


def test_admins_and_teams_actions_and_rules(onprem):
    app = onprem["app"]
    owner = web(app, "a@example.com")
    tok = csrf(owner, "/teams")
    assert "Owner" in owner.get("/teams").text
    # New team, an agent put in it (the panel reopens), the team card shows it.
    assert "Team added" in owner.post("/teams", data={"csrf": tok, "name": "Billing inbound"}, follow_redirects=False).headers["location"].replace("%20", " ")
    with SessionLocal() as db:
        u = User(org_id=onprem["org_a"], name="Ravi K")
        db.add(u)
        db.commit()
        uid, tid = u.id, db.query(Team).filter(Team.name == "Billing inbound").one().id
    page = owner.get("/teams").text
    assert "1 agent is in no team" in page and "No supervisor" in page and "Organisation rules" in page
    r = owner.post("/teams/assign", data={"csrf": tok, "user_id": uid, "team_id": tid, "open": "put"}, follow_redirects=False)
    assert "open=put" in r.headers["location"]
    assert "Every agent is in a team" in owner.get("/teams").text
    # Invite an admin (owner only), a supervisor of the team.
    r = owner.post("/teams/staff", data={"csrf": tok, "name": "Imran Q", "email": "imran@example.com", "role": "admin"})
    assert r.status_code == 200 and "Temporary password" in r.text and 'href="/teams"' in r.text
    sup = add_signin(onprem, "supervisor", teams=[tid], rights=["listen"])
    page = owner.get("/teams").text
    assert "No supervisor" not in page and "Listen" in page and "return confirm('Change the role or rights of this sign-in?')" in page
    with SessionLocal() as db:
        imran = db.query(AdminUser).filter(AdminUser.email == "imran@example.com").one().id
    # Reset password and switch off (owner only), back on Admins and teams.
    r = owner.post(f"/team/{imran}/reset", data={"csrf": tok})
    assert r.status_code == 200 and 'href="/teams"' in r.text
    r = owner.post(f"/team/{imran}/toggle", data={"csrf": tok}, follow_redirects=False)
    assert r.headers["location"].startswith("/teams?msg=Switched%20off")
    with SessionLocal() as db:
        assert db.get(AdminUser, imran).active is False
        owner_id = db.query(AdminUser).filter(AdminUser.email == "a@example.com").one().id
    assert "cannot be switched off" in owner.post(f"/team/{owner_id}/toggle", data={"csrf": tok}, follow_redirects=False).headers["location"].replace("%20", " ")
    owner.post(f"/team/{imran}/toggle", data={"csrf": tok})
    # An admin: no Admin role on offer, no reset or switch-off, cannot change themselves, other admins or the owner.
    with SessionLocal() as db:
        a = db.get(AdminUser, imran)
        a.must_change_password, a.password_hash = False, security.hash_password(PASSWORD)
        db.commit()
    adm = web(app, "imran@example.com")
    atok = csrf(adm, "/teams")
    page = adm.get("/teams").text
    assert '<option value="admin">Admin</option>' not in page and f'action="/team/{sup}/reset"' not in page
    assert "Your own sign-in: only the owner can change it." in page
    assert "Only the owner can add admins" in adm.post("/teams/staff", data={"csrf": atok, "name": "X", "email": "x@example.com", "role": "admin"},
                                                       follow_redirects=False).headers["location"].replace("%20", " ")
    assert "your own role" in adm.post(f"/teams/staff/{imran}", data={"csrf": atok, "role": "admin"}, follow_redirects=False).headers["location"].replace("%20", " ")
    assert adm.post(f"/team/{sup}/toggle", data={"csrf": atok}, follow_redirects=False).status_code == 403
    assert adm.post(f"/team/{sup}/reset", data={"csrf": atok}, follow_redirects=False).status_code == 403
    assert "Saved" in adm.post(f"/teams/staff/{sup}", data={"csrf": atok, "role": "auditor"}, follow_redirects=False).headers["location"]
    assert owner.post("/teams", data={"csrf": "wrong", "name": "X"}).status_code == 403, "CSRF still checked"


def test_settings_agents_pcs_and_password(onprem):
    app = onprem["app"]
    owner = web(app, "a@example.com")
    tok = csrf(owner)
    r = owner.post("/settings/agents", data={"csrf": tok, "grace_days": "5", "message": "Team meeting at 4"}, follow_redirects=False)
    assert r.headers["location"].startswith("/settings?msg=Saved")
    with SessionLocal() as db:
        org = db.get(Org, onprem["org_a"])
        assert org.grace_days == 5 and org.agent_message == "Team meeting at 4"
    assert "error=" in owner.post("/settings/agents", data={"csrf": tok, "grace_days": "40"}, follow_redirects=False).headers["location"]
    add_signin(onprem, "admin")
    adm = web(app, "admin@example.com")
    assert "Only the owner can change these" in adm.get("/settings").text
    assert adm.post("/settings/agents", data={"csrf": csrf(adm), "grace_days": "9"}, follow_redirects=False).status_code == 403
    # Password: the answer comes back to Settings; nowhere else.
    r = owner.post("/password", data={"csrf": tok, "current": "wrong one", "new": "x" * 12, "again": "x" * 12, "back": "/settings"}, follow_redirects=False)
    assert r.headers["location"].startswith("/settings?error=") and "tab=account" in r.headers["location"]
    r = owner.post("/password", data={"csrf": tok, "current": PASSWORD, "new": "short", "again": "short", "back": "https://evil.example"}, follow_redirects=False)
    assert r.headers["location"].startswith("/password?error=")
    new = "a brand new password 1"
    r = owner.post("/password", data={"csrf": tok, "current": PASSWORD, "new": new, "again": new, "back": "/settings"}, follow_redirects=False)
    assert r.headers["location"].startswith("/settings?msg=Password") and "tab=account" in r.headers["location"]
    assert owner.get("/settings?tab=account").status_code == 200, "this browser stays signed in"


def test_server_page_shows_real_figures(onprem, tmp_path):
    owner = web(onprem["app"], "a@example.com")
    page = owner.get("/server").text
    assert "ClearSpeak Admin Server " + link.VERSION in page and settings.public_url in page
    assert "Cloud check-in" in page and "SQLite" in page and "Recordings drive" in page
    assert "Back up now" not in page, "no button for what the portal cannot do"


def test_audit_log_in_words_with_filters_and_export(onprem):
    app = onprem["app"]
    owner = web(app, "a@example.com")
    tok = csrf(owner)
    owner.post("/settings/agents", data={"csrf": tok, "grace_days": "4", "message": ""})
    page = owner.get("/audit").text
    assert "Anitha D</b> changed the settings for agents" in page and "Today" in page and "org_agent_settings" in page
    signins = owner.get("/audit?kind=signin").text
    assert "signed in" in signins and "org_agent_settings" not in signins
    assert "org_agent_settings" not in owner.get("/audit?q=nothing-like-this").text
    assert "org_agent_settings" in owner.get("/audit?q=Anitha").text
    with SessionLocal() as db:
        db.add(AuditLog(admin_id=None, org_id=onprem["org_b"], action="user_create", target_type="user", target_id="x"))
        db.commit()
    assert "user_create" not in owner.get("/audit?days=0").text, "only this organisation"
    r = owner.get("/audit?export=1&days=0")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv") and "org_agent_settings" in r.text
    assert "audit_export" in owner.get("/audit").text, "an export is logged"


def test_cloud_audit_page_still_renders(world):
    c = web(world["app"], "super@example.com")
    r = c.get("/audit")
    assert r.status_code == 200 and "Time (UTC)" in r.text and "login" in r.text
    assert c.get("/audit?kind=signin&q=super&days=0").status_code == 200
    assert web(world["app"], "a@example.com").get("/audit").status_code == 200

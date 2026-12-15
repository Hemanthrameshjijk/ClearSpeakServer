"""Admin Server pages Agents (/agents) and Add agents (/agents/add): real data, filters, CSV, statuses, who may open them,
and the installer command matching what Downloads gives."""

import csv
import io
import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from conftest import PASSWORD
from licsrv import security, service
from licsrv.agent2 import api
from licsrv.agent2.models import AdminScope, EnrollToken, Team, UserTeam
from licsrv.config import settings
from licsrv.db import SessionLocal
from licsrv.main import create_app
from licsrv.models import ActivationCode, AdminUser, License, User


def web(app, email):
    c = TestClient(app)
    assert c.post("/login", data={"email": email, "password": PASSWORD}, follow_redirects=False).status_code == 303
    return c


def csrf(c, path):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def lic(db, org, admin_id, user, code, days, feats=("nc", "bvc", "accent"), status="active"):
    db.add(License(org_id=org, user_id=user.id, device_code=code, devices=[], features=list(feats), status=status, issued_by=admin_id, token="t",
                   expires_at=datetime.now(timezone.utc) + timedelta(days=days)))


@pytest.fixture()
def onprem(world):
    app = create_app(world["provider"], mode="onprem")
    org = world["org_a"]
    with SessionLocal() as db:
        owner = db.query(AdminUser).filter(AdminUser.org_id == org).one()
        billing, night = Team(org_id=org, name="Billing inbound"), Team(org_id=org, name="Night shift")
        db.add_all([billing, night])
        people = {n: User(org_id=org, name=n, email=f"{n.split()[0].lower()}@acme.test", employee_id=f"E-{i}")
                  for i, n in enumerate(("Priya S", "Ravi K", "Meena R", "Kavya T", "Mohan J", "Asha P"))}
        people["Mohan J"].active = False
        db.add_all(people.values())
        db.flush()
        db.add_all([UserTeam(user_id=people["Priya S"].id, team_id=billing.id), UserTeam(user_id=people["Meena R"].id, team_id=night.id)])
        lic(db, org, owner.id, people["Priya S"], "AAAA-0001", 200)
        lic(db, org, owner.id, people["Ravi K"], "AAAA-0002", 100, ("nc", "bvc"))
        lic(db, org, owner.id, people["Ravi K"], "AAAA-0003", 100, ("nc",))
        lic(db, org, owner.id, people["Meena R"], "AAAA-0004", 6)
        lic(db, org, owner.id, people["Mohan J"], "AAAA-0005", 50, status="revoked")
        db.add(ActivationCode(org_id=org, user_id=people["Asha P"].id, code_hash="h" * 64, features=["accent"], days=30, created_by=owner.id,
                              expires_at=datetime.now(timezone.utc) + timedelta(hours=5)))
        db.commit()
        ids = {n: u.id for n, u in people.items()}
        teams = {"billing": billing.id, "night": night.id}
    yield {"app": app, "world": world, "ids": ids, "teams": teams, "owner": web(app, "a@example.com")}
    service.issue_guard, service.mode = None, "cloud"


def add_signin(env, role):
    with SessionLocal() as db:
        a = AdminUser(org_id=env["world"]["org_a"], email=f"{role}@example.com", role=role, password_hash=security.hash_password(PASSWORD),
                      totp_secret=security.new_totp_secret(), totp_enabled=False)
        db.add(a)
        db.flush()
        db.add(AdminScope(admin_id=a.id, team_ids=[], rights=[]))
        db.commit()
    return web(env["app"], f"{role}@example.com")


def row_of(page, name):
    """The table row of one person (from their name to the end of the row)."""
    i = page.index(f"<b>{name}</b>")
    return page[i: page.index("</tr>", i)]


def test_agents_page_shows_people_with_real_statuses(onprem):
    page = onprem["owner"].get("/agents").text
    assert "Agents" in page and "4 of 50 seats in use" in page
    assert re.search(r"People<b>6</b>", page) and re.search(r"PCs<b>4</b>", page) and re.search(r"Licenses<b>4</b>", page)
    priya = row_of(page, "Priya S")
    assert "Billing inbound" in priya and "1 PC" in priya and 'tag ok">Active' in priya
    ravi = row_of(page, "Ravi K")
    assert "2 PCs" in ravi and "No team" in ravi and 'chip feat off" title="Accent conversion (off)' in ravi
    assert "Ends in " in row_of(page, "Meena R") and "tag warn" in row_of(page, "Meena R")
    kavya = row_of(page, "Kavya T")
    assert "No PC yet" in kavya and "Waiting to enrol" in kavya
    assert "Switched off" in row_of(page, "Mohan J")
    asha = row_of(page, "Asha P")  # waiting, with an activation code that gives accent only
    assert "Waiting to enrol" in asha and 'chip feat off" title="Noise cancellation (off)' in asha
    # Manage panel: the existing actions for each PC and the person.
    for action in ("/licenses/", "/renew", "/change", "/replace-device", "/revoke", "/file", "/teams/assign", "/deactivate", "/activate?user_id=",
                   "/licenses/new?user_id="):
        assert action in page, action
    assert 'action="/users"' in page, "Add person stays reachable"
    assert 'href="/agents/add"' in page and "Export CSV" in page


def test_filters_paging_and_csv(onprem):
    c, t = onprem["owner"], onprem["teams"]
    page = c.get("/agents", params={"q": "e-1"}).text  # employee ID
    assert "<b>Ravi K</b>" in page and "<b>Priya S</b>" not in page
    page = c.get("/agents", params={"q": "PRIYA@acme"}).text
    assert "<b>Priya S</b>" in page and "1 of 1" in page
    page = c.get("/agents", params={"team": t["night"]}).text
    assert "<b>Meena R</b>" in page and "<b>Priya S</b>" not in page
    page = c.get("/agents", params={"team": "none"}).text
    assert "<b>Ravi K</b>" in page and "<b>Meena R</b>" not in page
    assert "<b>Kavya T</b>" in c.get("/agents", params={"status": "waiting"}).text
    assert "No one matches" in c.get("/agents", params={"q": "nobody"}).text
    r = c.get("/agents", params={"status": "waiting", "export": 1})
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][0] == "Name" and sorted(x[0] for x in rows[1:]) == ["Asha P", "Kavya T"]
    allrows = list(csv.reader(io.StringIO(c.get("/agents?export=1").text)))[1:]
    ravi = next(x for x in allrows if x[0] == "Ravi K")
    assert ravi[4] == "2" and ravi[5] == "Noise Voices" and ravi[6] == "Active"
    # paging
    with SessionLocal() as db:
        db.add_all([User(org_id=onprem["world"]["org_a"], name=f"Zed {i:02d}") for i in range(30)])
        db.commit()
    p1 = c.get("/agents").text
    assert "25 of 36" in p1 and "page=2" in p1
    p2 = c.get("/agents", params={"page": 2}).text
    assert "11 of 36" in p2 and "<b>Zed 29</b>" in p2


def test_users_page_leads_to_agents_and_add_person_works(onprem):
    c = onprem["owner"]
    r = c.get("/users?msg=hi", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/agents?msg=hi"
    r = c.post("/users", data={"csrf": csrf(c, "/agents"), "name": "Nia New"})
    assert r.status_code == 200 and "<b>Nia New</b>" in r.text and "Nia New added" in r.text
    r = c.post("/users", data={"csrf": csrf(c, "/agents"), "name": "  "})
    assert 'data-autoopen="1"' in r.text and "Enter a name." in r.text


def test_devices_and_licenses_show_the_tabs_on_an_admin_server(onprem):
    c = onprem["owner"]
    for path in ("/devices", "/licenses"):
        page = c.get(path).text
        assert re.search(r"People<b>6</b>", page), path
    assert 'aria-current="page">Licenses<b>' in c.get("/licenses").text


def test_add_agents_page_and_installer_command(onprem):
    c, org = onprem["owner"], onprem["world"]["org_a"]
    with SessionLocal() as db:
        owner = db.query(AdminUser).filter(AdminUser.org_id == org).one()
        db.add_all([EnrollToken(org_id=org, name="Pilot accent", token_hash="a" * 64, features=["nc"], days=30, max_uses=5, uses=5, created_by=owner.id),
                    EnrollToken(org_id=org, name="Old floor", token_hash="b" * 64, features=["nc"], days=30, revoked=True, created_by=owner.id),
                    EnrollToken(org_id=org, name="Floor 2 PCs", token_hash="c" * 64, features=["nc", "bvc"], days=30, team_id=onprem["teams"]["billing"],
                                max_uses=60, uses=38, created_by=owner.id)])
        db.commit()
    page = c.get("/agents/add").text
    assert "Add agents" in page and "46 seats free" in page
    for text in ("New installer setting", "Make a code", 'href="/activate"', "Issue license", 'href="/licenses/new"', 'action="/downloads"'):
        assert text in page, text
    assert "Used up" in page and "Access disabled" in page and "38 / 60" in page and "Billing inbound" in page
    cmd = f"msiexec /i ClearSpeak.msi /qn SERVER={settings.public_url} ENROLL=[TOKEN]"
    assert cmd in page and "Copy Installation Command" in page and "Disable Installation Access" in page and "Advanced Installation Options" in page
    # The command is the one Downloads gives, with the real token in place of [TOKEN].
    made = c.post("/downloads", data={"csrf": csrf(c, "/agents/add"), "name": "Floor 3", "days": 30, "features": ["nc"]}).text
    token = re.search(r"(CSE1-[A-Za-z0-9_\-]+)", made).group(1)
    assert cmd.replace("[TOKEN]", token) in made
    assert "Back to Add agents" in made
    with SessionLocal() as db:
        assert db.query(EnrollToken).filter(EnrollToken.token_hash == api.hash_token(token)).one().name == "Floor 3"
    assert "Floor 3" in c.get("/agents/add").text


def test_unlimited_plan_says_so(onprem, monkeypatch):
    monkeypatch.setattr(settings, "unlimited_seats", True)
    c = onprem["owner"]
    assert "4 seats in use · unlimited plan" in c.get("/agents").text
    assert "Unlimited seats" in c.get("/agents/add").text


@pytest.mark.parametrize("role", ["supervisor", "auditor"])
def test_supervisor_and_auditor_cannot_open_them(onprem, role):
    c = add_signin(onprem, role)
    for path in ("/agents", "/agents/add", "/agents?export=1", "/users"):
        assert c.get(path, follow_redirects=False).status_code in (303, 403), path
    assert 'href="/agents"' not in c.get("/reports").text


def test_admin_role_opens_them(onprem):
    c = add_signin(onprem, "admin")
    assert c.get("/agents").status_code == 200 and c.get("/agents/add").status_code == 200


def test_names_in_confirm_prompts_cannot_break_out_of_the_script(onprem):
    """A name with a quote must not break out of the confirm text (it would run as script, or skip the question): it sits
    escaped in a data-confirm attribute that the panel shows as plain text."""
    with SessionLocal() as db:
        db.get(User, onprem["ids"]["Kavya T"]).name = "Kav'); alert(1); ('"
        db.add(Team(org_id=onprem["world"]["org_a"], name="Ops'); alert(2); ('"))
        db.commit()
    page = onprem["owner"].get("/agents").text
    assert 'data-confirm="Switch Kav&#39;); alert(1); (&#39; off?"' in page
    assert "confirm('Switch" not in page and "alert(1); ('" not in page
    teams = onprem["owner"].get("/teams").text
    assert 'data-confirm="Remove team Ops&#39;); alert(2); (&#39;?"' in teams
    assert "confirm('Remove team" not in teams and "alert(2); ('" not in teams

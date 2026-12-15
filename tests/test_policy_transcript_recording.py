"""Policy settings for the PC's live transcript, call recording and admin password; faster delivery (heartbeat next_s,
Refresh rules now); transcripts refused when the policy says so; who may change a sign-in's role or rights; confirm
dialogs; what Supervisors and Auditors see on the dashboard; policy versions when team membership changes."""

import base64
import hashlib
import re

import pytest

from conftest import PASSWORD
from licsrv import security
from licsrv.agent2 import api, policy as pol
from licsrv.agent2.models import AdminScope, AgentCommand, Policy, Team, Transcript, UserTeam
from licsrv.db import SessionLocal
from licsrv.models import AdminUser, Device, Org
from test_agent2 import Agent, make_token, set_policy
from test_agent2_web import add_signin, csrf, setup, web  # noqa: F401  (setup is a fixture)


def signed(world, agent):
    return pol.verify(agent.call("POST", "/v2/agent/policy", {}).json()["policy"], world["provider"].public_key())


def b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def check_hash(stored, password):
    algo, rounds, salt, dk = stored.split("$")
    assert algo == "pbkdf2-sha256" and rounds == "100000" and "=" not in salt + dk
    salt = b64d(salt)
    assert len(salt) == 16
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000, dklen=32) == b64d(dk)


def level(org_id, scope, sid):
    with SessionLocal() as db:
        p = db.query(Policy).filter(Policy.org_id == org_id, Policy.scope == scope, Policy.scope_id == sid).one_or_none()
        return dict(p.data["settings"]) if p else {}


def admin_named(world, email, role="admin"):
    with SessionLocal() as db:
        a = AdminUser(org_id=world["org_a"], email=email, role=role, password_hash=security.hash_password(PASSWORD),
                      totp_secret=security.new_totp_secret(), totp_enabled=False)
        db.add(a)
        db.flush()
        db.add(AdminScope(admin_id=a.id, team_ids=[], rights=[]))
        db.commit()
        return a.id


# ---- 1. policy settings ----------------------------------------------------------------------------------------------
def test_new_settings_have_their_defaults_and_reach_the_signed_policy(setup):
    world, agent, owner = setup
    doc = signed(world, agent)
    s = doc["settings"]
    assert s["transcription"] == "agent" and s["call_recording"] == "agent"
    assert s["settings_password"] is True, "the app has always asked for its admin password; the default keeps that"
    assert s["settings_password_hash"] == ""
    good = pol.hash_app_password("Correct horse 1")
    set_policy(agent.dev, "org", {"settings": {"transcription": "on", "call_recording": "off", "settings_password_hash": good}})
    s = signed(world, agent)["settings"]
    assert s["transcription"] == "on" and s["call_recording"] == "off" and s["settings_password_hash"] == good


def test_clean_keeps_only_valid_values_for_the_new_settings():
    good = pol.hash_app_password("hunter2hunter2")
    out = pol.clean({"settings": {"transcription": "maybe", "call_recording": "on", "settings_password_hash": "plain text"}})["settings"]
    assert out == {"call_recording": "on"}
    assert pol.clean({"settings": {"settings_password_hash": ""}})["settings"] == {"settings_password_hash": ""}
    assert pol.clean({"settings": {"settings_password_hash": good}})["settings"] == {"settings_password_hash": good}
    for bad in (good.replace("100000", "1000"), good + "A", good[:-1], "pbkdf2-sha256$100000$abc$def", good.replace("pbkdf2-sha256", "md5")):
        assert pol.clean({"settings": {"settings_password_hash": bad}})["settings"] == {}, bad


def test_app_password_hash_is_the_agreed_pbkdf2_format():
    salt = bytes(range(16))
    text = pol.hash_app_password("pässword", salt)
    dk = hashlib.pbkdf2_hmac("sha256", "pässword".encode("utf-8"), salt, 100000, dklen=32)
    assert text == "pbkdf2-sha256$100000$" + base64.urlsafe_b64encode(salt).decode().rstrip("=") + "$" + \
        base64.urlsafe_b64encode(dk).decode().rstrip("=")
    assert check_hash(pol.hash_app_password("x" * 9), "x" * 9)
    assert pol.hash_app_password("same") != pol.hash_app_password("same"), "a new random salt every time"


def test_show_value_uses_words_and_never_the_hash():
    assert pol.show_value("recording", "agent") == "Yes, when the agent records"
    assert pol.show_value("recording", "never") == "No" and pol.show_value("recording", "always") == "Yes"
    assert pol.show_value("preshift", "required") == "Required before work"
    assert pol.show_value("update_ring", "pilot") == "Pilot"
    assert pol.show_value("transcription", "off") == "Off, locked" and pol.show_value("call_recording", "agent") == "Agent chooses"
    h = pol.hash_app_password("abcdefgh")
    assert pol.show_value("settings_password_hash", h) == "Custom password set"
    assert pol.show_value("settings_password_hash", "") == "Built-in password"
    assert pol.SETTING_LABELS["recording"] == "Send call recordings to this server"
    assert pol.SETTING_LABELS["settings_password"] == "App settings need the admin password"
    assert pol.SETTING_LABELS["transcription"] == "Live transcript on the PC" and pol.SETTING_LABELS["call_recording"] == "Record calls on the PC"


def test_policy_form_shows_words_sets_password_and_never_shows_it(setup):
    world, agent, owner = setup
    org = world["org_a"]
    page = owner.get("/policies").text
    for words in ("Live transcript on the PC", "Record calls on the PC", "Send call recordings to this server", "Yes, when the agent records",
                  "Required before work", "On, locked", "Off, locked", "Set the app's admin password", "Use the built-in password",
                  'autocomplete="new-password"', 'minlength="8"', "This reaches 1 person", "Refresh rules on all PCs now"):
        assert words in page, words
    assert ">agent<" not in page and ">never<" not in page, "raw values are not shown in the selects"
    form = {"csrf": csrf(owner, "/policies"), "scope": "org", "s_transcription": "on", "s_call_recording": "off", "app_password": "Floor2-secret"}
    r = owner.post("/policies", data=form, follow_redirects=False)
    assert "15 seconds" in r.headers["location"].replace("%20", " ")
    stored = level(org, "org", org)
    assert stored["transcription"] == "on" and stored["call_recording"] == "off"
    assert check_hash(stored["settings_password_hash"], "Floor2-secret")
    doc = signed(world, agent)
    assert doc["settings"]["settings_password_hash"] == stored["settings_password_hash"]
    page = owner.get("/policies").text
    assert stored["settings_password_hash"] not in page and "Custom password set" in page
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
        from licsrv.models import AuditLog
        assert all(stored["settings_password_hash"] not in str(a.detail) for a in db.query(AuditLog).all()), "not in the audit log either"
    prev = owner.get(f"/policies?preview={uid}").text
    assert "Custom password set" in prev and stored["settings_password_hash"] not in prev and "Agent chooses" in prev
    # Blank keeps the password this level has; other changes still save.
    owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "org", "s_transcription": "agent", "app_password": ""})
    again = level(org, "org", org)
    assert again["settings_password_hash"] == stored["settings_password_hash"] and again["transcription"] == "agent"
    # Too short: refused, nothing saved.
    r = owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "org", "app_password": "short"}, follow_redirects=False)
    assert "8 to 200" in r.headers["location"].replace("%20", " ") and level(org, "org", org) == again
    # The built-in password is stored as "" (it beats a custom one above).
    owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "org", "app_password": "ignored-password", "app_password_builtin": "on"})
    assert level(org, "org", org)["settings_password_hash"] == ""
    assert signed(world, agent)["settings"]["settings_password_hash"] == ""


def test_password_form_cannot_store_a_raw_value(setup):
    world, agent, owner = setup
    org = world["org_a"]
    owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "org", "s_settings_password_hash": "not-a-hash"})
    assert "settings_password_hash" not in level(org, "org", org)


# ---- 2. faster delivery --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("env,want", [(None, 10), ("30", 30), ("2", 5), ("1000", 300), ("soon", 10)])
def test_heartbeat_tells_the_pc_when_to_come_back(setup, monkeypatch, env, want):
    world, agent, owner = setup
    if env is None:
        monkeypatch.delenv("LICSRV_HEARTBEAT_S", raising=False)
    else:
        monkeypatch.setenv("LICSRV_HEARTBEAT_S", env)
    r = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()
    assert r["next_s"] == want
    assert {"server_time", "policy_ver", "commands", "update", "access"} <= set(r)
    assert api.ONLINE_SECONDS >= 3 * want or want > 30, "a PC shows online between heartbeats"


def test_refresh_rules_now_per_pc_and_for_all(setup):
    world, agent, owner = setup
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "1.4.0"})
    page = owner.get("/live").text
    assert "Refresh rules now" in page and 'value="refresh_policy"' in page
    assert "logs now?\" data-confirm-text=" in page and 'data-confirm-yes="Collect logs"' in page, "Collect logs asks first"
    assert "PC out of ClearSpeak?\" data-confirm-text=" in page and 'data-confirm-yes="Sign out PC" data-confirm-danger' in page
    assert "return confirm(" not in page, "no browser pop-ups: the site's own panel asks"

    assert 'name="text" required maxlength="500"' in page
    r = owner.post(f"/live/{agent.dev}/command", data={"csrf": csrf(owner, "/live"), "type": "refresh_policy"}, follow_redirects=False)
    assert "about 15 seconds" in r.headers["location"].replace("%20", " ")
    cmds = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()["commands"]
    assert [c["type"] for c in cmds] == ["refresh_policy"]
    r = owner.post("/policies/refresh", data={"csrf": csrf(owner, "/policies")}, follow_redirects=False)
    assert "Asked 1 PC" in r.headers["location"].replace("%20", " ")
    with SessionLocal() as db:
        assert db.query(AgentCommand).filter(AgentCommand.type == "refresh_policy").count() == 2


def test_a_supervisor_may_refresh_rules_but_not_for_everyone(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        t = Team(org_id=world["org_a"], name="Day")
        db.add(t)
        db.flush()
        db.add(UserTeam(user_id=db.get(Device, agent.dev).user_id, team_id=t.id))
        db.commit()
        tid = t.id
    sup = add_signin(world, "supervisor", teams=[tid])
    assert "Refresh rules now" in sup.get("/live").text
    sup.post(f"/live/{agent.dev}/command", data={"csrf": csrf(sup, "/live"), "type": "refresh_policy"})
    assert sup.post("/policies/refresh", data={"csrf": csrf(sup, "/live")}, follow_redirects=False).status_code in (303, 403)
    with SessionLocal() as db:
        assert db.query(AgentCommand).filter(AgentCommand.type == "refresh_policy").count() == 1


# ---- 3. transcripts follow the policy ------------------------------------------------------------------------------------------
def test_transcripts_refused_like_recordings_when_switched_off(setup):
    world, agent, owner = setup
    body = {"call_id": "c1", "segments": [{"speaker": "agent", "start_ms": 0, "end_ms": 10, "text": "hello"}]}
    r = agent.call("POST", "/v2/agent/transcripts", body)
    assert r.status_code == 200 and r.json() == {"stored": False, "dropped": True, "detail": "Sending transcripts is switched off for this person."}
    set_policy(agent.dev, "org", {"settings": {"transcript_upload": True}})
    assert agent.call("POST", "/v2/agent/transcripts", body).json() == {"stored": True}
    set_policy(agent.dev, "user", {"settings": {"transcript_upload": False}})
    assert agent.call("POST", "/v2/agent/transcripts", body).json()["dropped"] is True, "the person's own rule wins"
    with SessionLocal() as db:
        assert db.query(Transcript).count() == 1


# ---- 4. who may change a sign-in ----------------------------------------------------------------------------------------------
def test_an_admin_cannot_change_their_own_or_another_admins_sign_in(setup):
    world, agent, owner = setup
    me = admin_named(world, "admin1@example.com")
    other = admin_named(world, "admin2@example.com")
    sup = admin_named(world, "sup1@example.com", "supervisor")
    adm = web(world, "admin1@example.com")

    def post(target, **form):
        r = adm.post(f"/teams/staff/{target}", data={"csrf": csrf(adm, "/teams"), **form}, follow_redirects=False)
        return r.headers["location"].replace("%20", " ").replace("%27", "'")

    assert "your own role or rights" in post(me, role="admin", rights=["listen", "download", "delete"])
    assert "Only the owner can change an admin" in post(other, role="supervisor", rights=["delete"])
    assert "Only the owner can make someone an admin" in post(sup, role="admin")
    with SessionLocal() as db:
        assert db.get(AdminScope, me).rights == [] and db.get(AdminUser, other).role == "admin" and db.get(AdminUser, sup).role == "supervisor"
    assert "Saved" in post(sup, role="auditor", rights=["listen"])
    with SessionLocal() as db:
        assert db.get(AdminUser, sup).role == "auditor" and db.get(AdminScope, sup).rights == ["listen"]
    page = adm.get("/teams").text
    assert "Your own sign-in: only the owner can change it." in page and "Only the owner can change an admin." in page
    assert f'action="/teams/staff/{me}"' not in page and f'action="/teams/staff/{other}"' not in page
    assert '<option value="admin">Admin</option>' not in page, "an admin is not offered the Admin role"
    # The owner still may change admins (but not their own owner sign-in).
    r = owner.post(f"/teams/staff/{other}", data={"csrf": csrf(owner, "/teams"), "role": "supervisor"}, follow_redirects=False)
    assert "Saved" in r.headers["location"]
    with SessionLocal() as db:
        assert db.get(AdminUser, other).role == "supervisor"
        owner_id = db.query(AdminUser).filter(AdminUser.org_id == world["org_a"], AdminUser.role == "owner").first().id
    r = owner.post(f"/teams/staff/{owner_id}", data={"csrf": csrf(owner, "/teams"), "role": "auditor"}, follow_redirects=False)
    assert "cannot be changed" in r.headers["location"].replace("%20", " ")
    teams = owner.get("/teams").text
    assert "s sign-in?\" data-confirm-text=" in teams and 'data-confirm-changes="1"' in teams, "role changes list old -> new"
    assert 'data-e="Sees and looks after only the teams ticked below."' in teams


def test_team_pages_stay_owner_only(setup):
    world, agent, owner = setup
    admin_named(world, "admin1@example.com")
    adm = web(world, "admin1@example.com")
    assert adm.get("/team", follow_redirects=False).status_code in (303, 403)
    with SessionLocal() as db:
        owner_id = db.query(AdminUser).filter(AdminUser.org_id == world["org_a"], AdminUser.role == "owner").first().id
    assert adm.post(f"/team/{owner_id}/toggle", data={"csrf": csrf(adm, "/teams")}, follow_redirects=False).status_code in (303, 403)


# ---- 5. confirm dialogs and required fields -------------------------------------------------------------------------------------
def test_confirm_dialogs_and_required_fields(setup):
    world, agent, owner = setup
    agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"})
    page = owner.get("/policies").text
    assert 'data-confirm-changes="csPolicyChanges"' in page and "Save these rules for" in page and "This reaches 1 person within about 15 seconds" in page
    teams = owner.get("/teams").text
    assert 'name="name" required maxlength="120"' in teams
    with SessionLocal() as db:
        from licsrv.agent2.models import Release
        db.add(Release(org_id=world["org_a"], version="1.5.0", ring="pilot", path="x", filename="x.msi", sha256="0" * 64, size=1))
        db.commit()
    upd = owner.get("/updates").text
    assert "csAsk({title: 'Offer '" in upd and 'data-was="pilot"' in upd
    assert 'data-confirm="Change what the ticked PCs install?"' in upd and 'data-confirm-changes="csUpdChanges"' in upd


# ---- 6. dashboard for supervisors and auditors -------------------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["supervisor", "auditor"])
def test_dashboard_hides_seats_and_licenses_from_supervisors_and_auditors(setup, role):
    world, agent, owner = setup
    assert "seats in use" in owner.get("/").text
    c = add_signin(world, role)
    r = c.get("/")
    assert r.status_code == 200 and "Your pages" in r.text
    for hidden in ("seats in use", "seats free", "Licenses ending", "Issue license", "subscription valid until"):
        assert hidden not in r.text, hidden


# ---- 7. policy versions follow team membership ----------------------------------------------------------------------------------------
def test_moving_a_person_to_another_team_raises_their_policy_version(setup):
    world, agent, owner = setup
    org = world["org_a"]
    with SessionLocal() as db:
        t = Team(org_id=org, name="Night")
        db.add(t)
        db.commit()
        tid = t.id
        uid = db.get(Device, agent.dev).user_id
    set_policy(agent.dev, "org", {"settings": {"recording": "always"}})
    set_policy(agent.dev, "team", {"settings": {"recording": "agent"}}, tid)
    set_policy(agent.dev, "org", {"settings": {"recording": "always", "can_quit": False}})  # org now has the highest version
    v1 = signed(world, agent)["ver"]
    owner.post("/teams/assign", data={"csrf": csrf(owner, "/teams"), "user_id": uid, "team_id": tid})
    doc = signed(world, agent)
    assert doc["settings"]["recording"] == "agent" and doc["ver"] > v1, "the PC only takes a higher version"
    hb = agent.call("POST", "/v2/agent/heartbeat", {"app_version": "1.4.0"}).json()
    assert hb["policy_ver"] == doc["ver"]
    # Unchanged team: no new version.
    owner.post("/teams/assign", data={"csrf": csrf(owner, "/teams"), "user_id": uid, "team_id": tid})
    assert signed(world, agent)["ver"] == doc["ver"]
    # Removing the team drops its rules; the version still goes up.
    owner.post(f"/teams/{tid}/delete", data={"csrf": csrf(owner, "/teams")})
    after = signed(world, agent)
    assert after["settings"]["recording"] == "always" and after["ver"] > doc["ver"]
    assert level(org, "user", uid) == {}, "the person's own rules are untouched"


def test_merge_precedence_and_plan_cap(setup):
    world, agent, owner = setup
    with SessionLocal() as db:
        t = Team(org_id=world["org_a"], name="Day")
        db.add(t)
        db.flush()
        db.add(UserTeam(user_id=db.get(Device, agent.dev).user_id, team_id=t.id))
        db.commit()
        tid = t.id
        org = db.get(Org, world["org_a"])
        plan = list(org.features or [])
    set_policy(agent.dev, "org", {"settings": {"transcription": "off", "call_recording": "on"}, "features": {"bvc": {"mode": "on"}}})
    set_policy(agent.dev, "team", {"settings": {"transcription": "on"}}, tid)
    set_policy(agent.dev, "user", {"settings": {"call_recording": "agent"}})
    doc = signed(world, agent)
    assert doc["settings"]["transcription"] == "on" and doc["settings"]["call_recording"] == "agent"
    for f, rule in doc["features"].items():
        if f not in plan:
            assert rule == {"mode": "off"}, f

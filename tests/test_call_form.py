"""The call form: questions the admin sets for the whole organisation or a team, checked, kept by the Policies page,
and sent to the PCs inside the signed policy (a team's form beats the organisation's)."""

import pytest

from licsrv.agent2 import policy as pol
from licsrv.config import settings
from licsrv.agent2.models import Team, UserTeam
from licsrv.db import SessionLocal
from licsrv.models import Device
from test_agent2_web import csrf, setup  # noqa: F401  (setup is a fixture)
from test_policy_transcript_recording import level, signed
from test_ui2_calls import key, seed, srv  # noqa: F401  (srv is a fixture)
from test_agent2_web import web
from licsrv.agent2.models import AgentCommand, AgentEvent, AgentFile


@pytest.fixture(autouse=True)
def _call_form_shown(monkeypatch):
    """The Call form is held back on the call page by default (next version); these tests cover it for when it is switched on."""
    monkeypatch.setattr(settings, "show_call_form", True)


def test_clean_form_keeps_valid_questions_only():
    ok = pol.clean_form([{"key": "cb", "label": "  Callback   number ", "type": "phone", "options": ["x"], "description": "d"},
                         {"key": "why", "label": "Reason", "type": "choice", "options": ["billing", "billing", " outage ", ""]}])
    assert ok == [{"key": "cb", "label": "Callback number", "type": "phone", "options": [], "description": "d"},
                  {"key": "why", "label": "Reason", "type": "choice", "options": ["billing", "outage"], "description": ""}]
    assert pol.clean_form([{"key": "why", "label": "Reason", "type": "choice", "options": []}]) is None, "a list type needs answers"
    assert pol.clean_form([{"key": "a", "label": "A"}, {"key": "a", "label": "B"}]) is None, "keys are unique"
    assert pol.clean_form([{"key": "Bad Key", "label": "A"}]) is None
    assert pol.clean_form([{"key": "a", "label": "A", "type": "photo"}]) is None
    assert pol.clean_form([{"key": f"q{i}", "label": "Q"} for i in range(pol.FORM_MAX + 1)]) is None
    assert pol.clean_form(pol.FORM_EXAMPLE) == pol.FORM_EXAMPLE, "the built-in example is itself valid"
    assert pol.clean({"settings": {pol.FORM_FIELDS: "not json"}})["settings"] == {}
    assert pol.form_key("Callback number", set()) == "callback_number"
    assert pol.form_key("Callback number", {"callback_number"}) == "callback_number_2"
    assert pol.form_key("2nd phone", set()) == "q_2nd_phone"
    assert pol.show_value(pol.FORM_FIELDS, ok) == "2 questions"


def _form(owner, **extra):
    data = {"csrf": csrf(owner, "/call-form"), "scope": "org", "action": "save", "mode": "inherit",
            "key": ["", ""], "label": ["Callback number", "Reason"], "type": ["phone", "choice"],
            "options": ["", "billing, outage,\nnew service"], "description": ["The number to call back", ""]}
    data.update(extra)
    return data


def test_the_organisation_form_reaches_the_pc_signed(setup):
    world, agent, owner = setup
    org = world["org_a"]
    page = owner.get("/call-form").text
    assert "Call insights" in page and "Reason for the call" in page, "the built-in form is the starting point"
    assert "Start from the CRM form" in page and "Sale disposition" in page, "the CRM preset is offered"
    r = owner.post("/call-form", data=_form(owner, mode="on"), follow_redirects=False)
    assert r.status_code == 303 and "Saved%202%20questions" in r.headers["location"]
    stored = level(org, "org", org)
    assert stored["call_form"] == "on"
    assert stored[pol.FORM_FIELDS] == [
        {"key": "callback_number", "label": "Callback number", "type": "phone", "options": [], "description": "The number to call back"},
        {"key": "reason", "label": "Reason", "type": "choice", "options": ["billing", "outage", "new service"], "description": ""}]
    doc = signed(world, agent)["settings"]
    assert doc["call_form"] == "on" and doc[pol.FORM_FIELDS][1]["options"] == ["billing", "outage", "new service"]
    # Editing keeps each question's key (the PC's earlier answers stay matched to it).
    keys = [f["key"] for f in stored[pol.FORM_FIELDS]]
    owner.post("/call-form", data=_form(owner, key=keys, label=["Best number", "Reason"]), follow_redirects=False)
    assert [f["key"] for f in level(org, "org", org)[pol.FORM_FIELDS]] == keys
    # Saving the Policies page does not lose the questions.
    owner.post("/policies", data={"csrf": csrf(owner, "/policies"), "scope": "org", "s_transcription": "on", "app_password": ""},
               follow_redirects=False)
    assert level(org, "org", org)[pol.FORM_FIELDS][0]["label"] == "Best number"
    # A list question without answers is refused, nothing saved.
    r = owner.post("/call-form", data=_form(owner, options=["", ""]), follow_redirects=False)
    assert "error=" in r.headers["location"] and level(org, "org", org)[pol.FORM_FIELDS][0]["label"] == "Best number"
    # Back to the built-in form.
    owner.post("/call-form", data=_form(owner, action="inherit"), follow_redirects=False)
    assert pol.FORM_FIELDS not in level(org, "org", org)
    assert pol.FORM_FIELDS not in signed(world, agent)["settings"]


def test_a_team_form_beats_the_organisation_form(setup):
    world, agent, owner = setup
    org = world["org_a"]
    owner.post("/teams", data={"csrf": csrf(owner, "/teams"), "name": "Campaign B"})
    with SessionLocal() as db:
        team = db.query(Team).one()
        uid = db.query(Device).filter(Device.org_id == org).first().user_id
    owner.post("/teams/assign", data={"csrf": csrf(owner, "/teams"), "user_id": uid, "team_id": team.id})
    with SessionLocal() as db:
        assert db.get(UserTeam, uid).team_id == team.id
    owner.post("/call-form", data=_form(owner), follow_redirects=False)
    assert "Uses the organisation" in owner.get(f"/call-form?scope=team&id={team.id}").text
    owner.post("/call-form", data=_form(owner, scope="team", sid=team.id, label=["Policy number", ""], type=["text", "text"],
                                        options=["", ""]), follow_redirects=False)
    got = signed(world, agent)["settings"][pol.FORM_FIELDS]
    assert [f["label"] for f in got] == ["Policy number"], "the team's own form wins; an empty row is not a question"
    owner.post("/call-form", data=_form(owner, scope="team", sid=team.id, action="inherit"), follow_redirects=False)
    assert [f["label"] for f in signed(world, agent)["settings"][pol.FORM_FIELDS]] == ["Callback number", "Reason"]



def test_the_call_page_shows_the_pc_form_and_asks_the_pc_to_fill_it(srv, tmp_path):
    p = seed(srv, tmp_path)
    org, priya = srv["org_a"], p["priya"]
    owner = web(srv, "a@example.com")
    k = key(priya, "call-1")
    page = owner.get(f"/calls/{k}").text
    assert "Call insights" in page and "Send call insights to this server" in page, "off by default: says where to switch it on"
    with SessionLocal() as db:
        pol.save(db, org, "org", org, {"settings": {"form_upload": True}}, None)
        db.commit()
    page = owner.get(f"/calls/{k}").text
    assert "Read on the agent" not in page, "the page reads on this server only; the PC's own forms still arrive"
    r = owner.post("/calls-form/fill", data={"csrf": csrf(owner, f"/calls/{k}"), "key": k}, follow_redirects=False)
    assert "Asked%20the%20agent" in r.headers["location"]
    with SessionLocal() as db:
        cmd = db.query(AgentCommand).filter(AgentCommand.type == "fill_form").one()
        rec = db.query(AgentFile).filter(AgentFile.call_id == "call-1").one()
        assert cmd.device_id == priya["dev"] and cmd.args == {"call_id": "call-1", "start_ms": rec.start_ms}
        form = [{"key": "cb", "label": "Callback number", "type": "phone"}, {"key": "svc", "label": "Services", "type": "multi"}]
        db.add(AgentEvent(id="f1", org_id=org, device_id=priya["dev"], user_id=priya["uid"], type="call.form", ts=rec.start_ms + 1000,
                          body={"call_id": "call-1", "status": "done", "reviewed": False, "model": "Qwen3.5-2B-Q4_K_M", "form": form,
                                "fields": {"cb": "5635134659", "svc": ["tv", "internet"]}}))
        db.commit()
    page = owner.get(f"/calls/{k}").text
    assert "5635134659" in page and "tv, internet" in page and "Read on the PC &middot;" in page and "Read call again" not in page
    with SessionLocal() as db:
        db.add(AgentEvent(id="f2", org_id=org, device_id=priya["dev"], user_id=priya["uid"], type="call.form", ts=rec.start_ms + 2000,
                          body={"call_id": "call-1", "status": "done", "reviewed": True, "form": form, "fields": {"cb": "5635134000", "svc": []}}))
        db.commit()
    page = owner.get(f"/calls/{k}").text
    assert "Checked by the agent" in page and "5635134000" in page and "5635134659" not in page, "the checked answers replace the model's"
    r = owner.post("/calls-form/fill", data={"csrf": csrf(owner, f"/calls/{k}"), "key": "c.nope.call-1"}, follow_redirects=False)
    assert r.status_code in (303, 403, 404)
    with SessionLocal() as db:
        assert db.query(AgentCommand).filter(AgentCommand.type == "fill_form").count() == 1


def test_questions_asked_about_one_call_go_to_the_pc(srv, tmp_path):
    p = seed(srv, tmp_path)
    org, priya = srv["org_a"], p["priya"]
    owner = web(srv, "a@example.com")
    k = key(priya, "call-1")
    with SessionLocal() as db:
        pol.save(db, org, "org", org, {"settings": {"form_upload": True}}, None)
        db.commit()
    page = owner.get(f"/calls/{k}").text
    # Without this server's model there is no ask box (questions are answered on this server only); the request still works.
    assert "id=\"chat-form\"" not in page and "Call insights" in page
    data = {"csrf": csrf(owner, f"/calls/{k}"), "key": k, "ask_label": ["Was the claim number given?", "Reference number", ""],
            "ask_type": ["choice", "text", "text"], "ask_options": ["yes, no", "", ""], "ask_description": ["", "", ""]}
    r = owner.post("/calls-form/fill", data=data, follow_redirects=False)
    assert "your%202%20questions" in r.headers["location"]
    with SessionLocal() as db:
        cmd = db.query(AgentCommand).filter(AgentCommand.type == "fill_form").one()
        assert [f["label"] for f in cmd.args["fields"]] == ["Was the claim number given?", "Reference number"]
        assert cmd.args["fields"][0]["options"] == ["yes", "no"] and all(f["key"].startswith("ask_") for f in cmd.args["fields"])
    bad = dict(data, ask_options=["", "", ""])
    r = owner.post("/calls-form/fill", data=bad, follow_redirects=False)
    assert "error=" in r.headers["location"]
    with SessionLocal() as db:
        assert db.query(AgentCommand).filter(AgentCommand.type == "fill_form").count() == 1, "an invalid question sends nothing"


def test_this_server_s_own_model_answers_from_the_stored_transcript(srv, tmp_path, monkeypatch):
    from licsrv.agent2 import askmodel

    p = seed(srv, tmp_path)
    org, priya = srv["org_a"], p["priya"]
    owner = web(srv, "a@example.com")
    k = key(priya, "call-1")
    page = owner.get(f"/calls/{k}").text
    assert "Re-run transcript" not in page and "copy the form_model folder" in page, "no model: a hint, no button"
    r = owner.post("/calls-form/fill", data={"csrf": csrf(owner, f"/calls/{k}"), "key": k, "where": "server"}, follow_redirects=False)
    assert "error=" in r.headers["location"] and "not%20installed" in r.headers["location"]

    seen = {}

    real = askmodel.answer_call

    def fake_ask(body):
        proof = "charged twice on my october bill"
        return {"reason": "Billing", "ask_was_a_refund_raised": {"quote": proof},
                "ask_why_did_they_call": {"quote": proof, "answer": "Charged twice in October"}, "summary": "null"}

    def spy(fields, segments, ask, *rest):
        seen["fields"], seen["text"] = fields, askmodel.transcript_text(segments)
        return real(fields, segments, fake_ask, *rest)

    monkeypatch.setattr(askmodel, "SYNC", True)
    monkeypatch.setattr(askmodel, "find_model", lambda: (tmp_path / "llama-server.exe", tmp_path / "Qwen3.5-2B-Q4_K_M.gguf"))
    monkeypatch.setattr(askmodel, "answer_call", spy)
    page = owner.get(f"/calls/{k}").text
    assert "Read on this server" in page and "Ask about this call" in page
    data = {"csrf": csrf(owner, f"/calls/{k}"), "key": k, "where": "server",
            "ask_label": ["Was a refund raised?", "Why did they call?", ""], "ask_type": ["choice", "text", "text"],
            "ask_options": ["yes, no", "", ""], "ask_description": ["", "", ""]}
    r = owner.post("/calls-form/fill", data=data, follow_redirects=False)
    assert r.status_code == 303 and "reading%20the%20call" in r.headers["location"]
    assert "Caller: I was charged twice on my October bill." in seen["text"] and "[masked]" in seen["text"]
    assert [f["key"] for f in seen["fields"]] == ["ask_was_a_refund_raised", "ask_why_did_they_call"], "only what was asked"
    with SessionLocal() as db:
        assert db.query(AgentCommand).filter(AgentCommand.type == "fill_form").count() == 0, "nothing goes to the PC"
        ev = db.query(AgentEvent).filter(AgentEvent.type == "call.form").one()
        assert ev.body["source"] == "server" and ev.body["status"] == "done" and ev.body["call_id"] == "call-1"
        assert ev.body["fields"]["ask_was_a_refund_raised"] == "yes"
    page = owner.get(f"/calls/{k}").text
    assert "Read on this server" in page and "Charged twice in October" in page and "Was a refund raised?" in page
    # The whole form, then a question again: every answer so far stays (questions asked earlier too).
    owner.post("/calls-form/fill", data={"csrf": csrf(owner, f"/calls/{k}"), "key": k, "where": "server"}, follow_redirects=False)
    assert len(seen["fields"]) == len(pol.FORM_EXAMPLE)
    data2 = dict(data, ask_label=["Was a refund raised?", "", ""])
    owner.post("/calls-form/fill", data=data2, follow_redirects=False)
    with SessionLocal() as db:
        last = db.query(AgentEvent).filter(AgentEvent.type == "call.form").order_by(AgentEvent.ts.desc(), AgentEvent.id).all()
        body = max(last, key=lambda e: (e.ts, len(e.body["form"]))).body
        assert len(body["form"]) == len(pol.FORM_EXAMPLE) + 2 and body["fields"]["ask_was_a_refund_raised"] == "yes"
        assert body["form"][-1]["key"] == "ask_was_a_refund_raised"


def test_questions_follow_the_transcript_so_the_model_reuses_it():
    from licsrv.agent2 import formfill

    body = formfill.whole_body([{"key": "a", "label": "A", "type": "text"}], "Agent: hi")
    user = body["messages"][1]["content"]
    assert user.index("Agent: hi") < user.index("Questions") and body["cache_prompt"] is True
    assert "Questions" not in body["messages"][0]["content"], "the system part is the same for every call and question"


def _lines(*said):
    return [(i * 5, side, text) for i, (side, text) in enumerate(said)]


def test_the_server_model_request_and_cleanup():
    from licsrv.agent2 import formfill

    fields = [{"key": "why", "label": "Reason", "type": "choice", "options": ["billing", "outage"]},
              {"key": "topics", "label": "Topics", "type": "multi", "options": ["a", "b"]},
              {"key": "otp", "label": "Code read out", "type": "choice", "options": ["yes", "no"]},
              {"key": "bill", "label": "Bill now", "type": "text"}]
    body = formfill.whole_body(fields, "Agent: hi")
    props = body["response_format"]["json_schema"]["schema"]["properties"]
    assert props["why"]["properties"]["answer"] == {"enum": ["billing", "outage", None]}
    assert set(props["otp"]["properties"]) == {"quote"}, "yes/no: only the proof is asked for"
    assert props["bill"]["properties"]["quote"]["maxLength"] == 200, "a long quote ran past max_tokens"
    assert body["chat_template_kwargs"] == {"enable_thinking": False} and body["temperature"] == 0
    text = "Caller: i read the six digit code from my email\nCaller: i pay two hundred and fourteen dollars and thirty seven cents now"
    got, quotes = formfill.finish_whole(fields, {
        "why": {"quote": "x", "answer": "sales"}, "topics": {"quote": None, "answer": ["a", "z", "a"]},
        "otp": {"quote": "the six digit code from my email"},
        "bill": {"quote": "two hundred and fourteen dollars and thirty seven cents", "answer": "224.37"}}, text)
    assert got == {"why": None, "topics": ["a"], "otp": "yes", "bill": "214.37"}, "amount from the quote, not the model's sum"
    got, _ = formfill.finish_whole(fields, {"otp": {"quote": "a code nobody said"}, "bill": {"quote": "nothing like this", "answer": "100.50"}}, text)
    assert got["otp"] == "no" and got["bill"] is None, "no proof: no, and an invented amount is dropped"
    assert formfill.finish_whole([fields[3]], {"bill": {"quote": "i pay two hundred", "answer": "no"}}, text)[0]["bill"] is None
    assert formfill.in_pieces(fields[2]) and formfill.in_pieces(fields[3]) and not formfill.in_pieces(fields[0])
    long = "\n".join(f"Agent: line {i} " + "x" * 90 for i in range(400))
    ps = formfill.parts(long, 7000, 600)
    assert len(ps) > 5 and all(len(p) <= 7000 for p in ps) and ps[1].split("\n")[0] in ps[0], "pieces overlap"
    joined, _ = formfill.join_parts(fields, [({"otp": "no", "bill": None}, {}), ({"otp": "yes", "bill": "60"}, {})])
    assert joined["otp"] == "yes" and joined["bill"] == "60"


def test_details_come_from_the_last_mention_in_the_call():
    from licsrv.agent2 import formfill, policy as pol

    lines = _lines(
        ("Caller", "i have your street address beginning with one nine three one"),
        ("Caller", "your address you gave us this four one two zero maple circle"),
        ("Caller", "number two two orlando florida three two eight zero one"),
        ("Agent", "three two seven eight nine it's winter park not orlando"),
        ("Caller", "apartment two two winter park florida three two seven eight nine"),
        ("Caller", "the phone number on the account is five five five zero one nine two three four seven"),
        ("Caller", "it's uh m m lopez at example dot com is that right"))
    rules = formfill.detail_rules(lines)
    assert rules["zip"] == "32789" and rules["city"] == "Winter Park" and rules["state"] == "FL", "the correction wins"
    assert rules["street"] == "4120 Maple Circle Apt 22" and rules["phone"] == "5550192347"
    model = {"caller_name": "Maria Lopez", "account_holder_name": "Winter Parks", "email": "mmlopez@example.com",
             "city": "Orlando", "zip_code": "32801"}
    out = formfill.apply_rules(pol.FORM_EXAMPLE, model, rules)
    assert out["city"] == "Winter Park" and out["zip_code"] == "32789" and out["street_address"].startswith("4120")
    assert out["account_holder_name"] is None, "a place is not a name"
    assert out["caller_name"] == "Maria Lopez" and out["email"] == "mmlopez@example.com", "spelled letters the patterns miss"
    assert formfill.apply_rules(pol.FORM_EXAMPLE, {"caller_name": "verizon's ai assistant"}, {})["caller_name"] is None
    assert formfill.spoken_amount("a hundred and five dollars for your tv") == "105"
    assert formfill.spoken_amount("one hundred and forty dollars and ninety two cents") == "140.92"
    assert formfill.spoken_digits("double five six") == "556"


def test_answers_must_be_backed_by_the_call():
    from licsrv.agent2 import formfill

    text = ("Agent: you don't need to pay like two hundred and fifteen dollars anymore\n"
            "Agent: so have you tried switching to some other channel\n"
            "Agent: what's your date of birth and can you help me with any one of your id\n"
            "Agent: in another ten to fifteen minutes we can get it activated")
    bill = {"key": "bill", "label": "What amount does the customer pay for TV now?", "type": "text"}
    steps = {"key": "steps", "label": "What troubleshooting steps did the agent suggest?", "type": "text"}
    dob = {"key": "dob", "label": "Agent requests DOB and ID", "type": "choice", "options": ["yes", "no"]}
    got, _ = formfill.finish_whole([bill], {"bill": {"quote": "have you tried switching to some other channel", "answer": "100.50"}}, text)
    assert got["bill"] is None, "a number that is not in its own quote is made up"
    got, _ = formfill.finish_whole([bill], {"bill": {"quote": "pay like two hundred and fifteen dollars", "answer": "The customer pays for TV."}}, text)
    assert got["bill"] == "215", "an amount question gets the amount from the quote"
    got, _ = formfill.finish_whole([steps], {"steps": {"quote": "have you tried switching to some other channel", "answer": "None, the agent activated it"}}, text)
    assert got["steps"] is None, "'None, ...' is not an answer"
    got, _ = formfill.finish_whole([dob], {"dob": {"quote": "the agent asked for the date of birth and an id"}}, text)
    assert got["dob"] == "yes", "a reworded quote close to the call's words is proof"
    got, _ = formfill.finish_whole([dob], {"dob": {"quote": "the customer bought a new car yesterday morning"}}, text)
    assert got["dob"] == "no", "an unrelated quote is not"
    why = {"key": "why", "label": "Was the pricing consistent? Explain", "type": "text"}
    got, _ = formfill.finish_whole([why], {"why": {"quote": "pay like two hundred and fifteen dollars",
                                                    "answer": "Yes: $105 a month, $60 the first month"}}, text)
    assert got["why"] == "Yes: $105 a month, $60 the first month", "an explanation is not turned into one amount"
    got, _ = formfill.finish_whole([bill], {"bill": {"quote": "pay like two hundred and fifteen dollars", "answer": "$215 a month"}}, text)
    assert got["bill"] == "215"
    bal = {"key": "bal", "label": "What was the balance and due date?", "type": "text"}
    text2 = text + "\nCaller: your total balance is one hundred and forty dollars and ninety two cents due on december fourteen"
    got, _ = formfill.finish_whole([bal], {"bal": {"quote": "one hundred and forty dollars and ninety two cents due on december fourteen",
                                                    "answer": "149.92 due on December 14"}}, text2)
    assert got["bal"] == "140.92 due on December 14", "the one amount in a sentence is the quote's"


def test_a_name_spelled_out_beats_a_garbled_one():
    from licsrv.agent2 import formfill, policy as pol

    lines = _lines(("Agent", "maria lopezvana"),
                   ("Caller", "okay then miss maria i will start this verification first your full name"),
                   ("Caller", "m a r i a x u s last name l o p e z"))
    rules = formfill.detail_rules(lines)
    assert rules["name"] == "Maria Lopez"
    out = formfill.apply_rules(pol.FORM_EXAMPLE, {"caller_name": "maria lopezvana", "account_holder_name": None}, rules)
    assert out["caller_name"] == "Maria Lopez" and out["account_holder_name"] is None


def test_first_and_last_name_questions_get_the_spelled_name():
    from licsrv.agent2 import formfill, policy
    fields = policy.FORM_CRM
    answers = {"first_name": "Mario", "last_name": "Lopezvana", "notes": "Asked about a new package."}
    out = formfill.apply_rules(fields, answers, {"name": "Maria Lopez", "city": "Winter Park"})
    assert (out["first_name"], out["last_name"]) == ("Maria", "Lopez")
    assert out["notes"] == "Asked about a new package."


def _server_fill(srv, tmp_path, monkeypatch, fake_ask, asked=None):
    """Seeds the calls, fills call-1 on this server with `fake_ask` as the model (and the questions `asked`, each
    (label, type, options)), and returns (owner, call key, the stored call.form bodies newest first)."""
    from licsrv.agent2 import askmodel

    p = seed(srv, tmp_path)
    owner = web(srv, "a@example.com")
    k = key(p["priya"], "call-1")
    monkeypatch.setattr(askmodel, "SYNC", True)
    monkeypatch.setattr(askmodel, "find_model", lambda: (tmp_path / "llama-server.exe", tmp_path / "Fake-Model.gguf"))
    monkeypatch.setattr(askmodel, "ask", fake_ask)
    fill = _filler(owner, k)
    fill(asked)
    return owner, k, fill


def _filler(owner, k):
    def fill(asked=None):
        data = {"csrf": csrf(owner, f"/calls/{k}"), "key": k, "where": "server"}
        if asked:
            data.update(ask_label=[a[0] for a in asked], ask_type=[a[1] for a in asked], ask_options=[a[2] for a in asked],
                        ask_description=["" for _ in asked])
        owner.post("/calls-form/fill", data=data, follow_redirects=False)
        with SessionLocal() as db:
            evs = db.query(AgentEvent).filter(AgentEvent.type == "call.form").order_by(AgentEvent.ts.desc()).all()
            return [e.body for e in evs]
    return fill


def test_a_broken_model_reply_is_not_sure_never_no(srv, tmp_path, monkeypatch):
    from licsrv.agent2 import askmodel, formfill

    otp = {"key": "otp", "label": "Was a one-time code read out?", "type": "choice", "options": ["yes", "no"]}
    got, quotes = formfill.finish_whole([otp], None, "Agent: your code is one two three four")
    assert got == {"otp": None} and quotes == {}, "no reply: not sure, not 'no'"
    got, _ = formfill.finish_whole([otp], {"other": 1}, "Agent: your code is one two three four")
    assert got["otp"] is None, "a yes/no the reply left out is not 'no'"
    unsure = set()
    got, _ = askmodel.answer_call([otp], [{"speaker": "agent", "start_ms": 0, "text": "your code is one two three four"}],
                                  lambda body: None, unsure)
    assert got == {"otp": None} and unsure == {"otp"}
    assert formfill.whole_body([{"key": "issue_summary", "label": "Summary", "type": "text"}], "x")[
        "response_format"]["json_schema"]["schema"]["properties"]["issue_summary"]["maxLength"] == formfill.SUMMARY_MAX

    # Every reply broken: the job failed, nothing is saved as answered.
    refund = ("Was a refund raised?", "choice", "yes, no")
    owner, k, fill = _server_fill(srv, tmp_path, monkeypatch, lambda body: None, [refund])
    bodies = fill()
    assert bodies[0]["status"] == "failed" and bodies[0]["fields"] == {}

    # Only the yes/no request broken: the rest is kept, the yes/no is left empty and the form needs checking.
    def half(body):
        props = body["response_format"]["json_schema"]["schema"]["properties"]
        if "ask_was_a_refund_raised" in props:
            return None
        return {"ask_reason": {"quote": "charged twice on my october bill", "answer": "billing"}}

    monkeypatch.setattr(askmodel, "ask", half)
    bodies = fill([refund, ("Reason", "choice", "billing, other")])
    b = bodies[0]
    assert b["status"] == "review" and b["fields"]["ask_was_a_refund_raised"] is None and b["fields"]["ask_reason"] == "billing"
    assert b["unsure"] == ["ask_was_a_refund_raised"] and "Was a refund raised?" in b["error"]
    page = owner.get(f"/calls/{k}").text
    assert "Needs checking" in page


def test_details_and_summary_must_be_said_in_the_call():
    from licsrv.agent2 import formfill, policy as pol

    text = ("Agent: thank you for calling may i have your name\n"
            "Caller: it's maria lopezvana m a r i a\n"
            "Caller: the phone number is five five five zero one nine two three four seven\n"
            "Caller: i live in winter park florida three two seven eight nine\n"
            "Caller: i pay two hundred and fourteen dollars a month for tv")
    form = {f["key"]: f for f in pol.FORM_EXAMPLE}
    fields = [form[k] for k in ("caller_name", "phone_number", "email", "city", "state", "zip_code", "issue_summary")]
    got, _ = formfill.finish_whole(fields, {
        "caller_name": "Maria Lopez", "phone_number": "555-019-2347", "email": "john.doe@gmail.com", "city": "Winter Park",
        "state": "FL", "zip_code": "32789",
        "issue_summary": "Maria asked why she pays $214 a month for TV."}, text)
    assert got["email"] is None, "the call never gives an email: a made-up one is dropped"
    assert got["caller_name"] == "Maria Lopez" and got["phone_number"] == "555-019-2347" and got["city"] == "Winter Park"
    assert got["state"] == "FL" and got["zip_code"] == "32789"
    assert got["issue_summary"] == "Maria asked why she pays $214 a month for TV."
    got, _ = formfill.finish_whole(fields, {
        "caller_name": "John Smith", "phone_number": "5551234567", "email": None, "city": "Orlando", "state": "TX",
        "zip_code": "32801", "issue_summary": "Maria asked why she pays $250 a month for TV."}, text)
    assert all(v is None for v in got.values()), got
    got, _ = formfill.finish_whole([form["issue_summary"]], {"issue_summary": "Maria spoke to Kevin about her TV bill."}, text)
    assert got["issue_summary"] is None, "a name the call never says"


def test_a_made_up_amount_in_a_sentence_is_dropped():
    from licsrv.agent2 import formfill

    text = "Caller: the customer paid by card today\nAgent: your installation is on december fourteenth at three"
    paid = {"key": "paid", "label": "How did the customer pay?", "type": "text"}
    got, _ = formfill.finish_whole([paid], {"paid": {"quote": "the customer paid by card today",
                                                     "answer": "Customer paid $100.50 by card"}}, text)
    assert got["paid"] is None, "the quote has no amount: the $100.50 is made up"
    got, _ = formfill.finish_whole([paid], {"paid": {"quote": "the customer paid by card today", "answer": "By card, today"}}, text)
    assert got["paid"] == "By card, today"
    when = {"key": "when", "label": "Installation date", "type": "text"}
    got, _ = formfill.finish_whole([when], {"when": {"quote": "installation is on december fourteenth at three",
                                                     "answer": "December 14 at 3"}}, text)
    assert got["when"] == "December 14 at 3", "numbers said as words count"


def test_pattern_rules_only_win_on_clear_evidence():
    from licsrv.agent2 import formfill, policy as pol

    # The agent spells their own name, the customer spells an email: neither is the customer's name.
    lines = _lines(("Agent", "hi my name is snega s n e g a how can i help"),
                   ("Caller", "my name is maria"),
                   ("Agent", "can you spell your email for me"),
                   ("Caller", "sure it is j d o e at example dot com"))
    rules = formfill.detail_rules(lines)
    assert "name" not in rules
    # A customer called Georgia is not in Georgia; "23 times on the way" is not a street.
    lines = _lines(("Caller", "hi this is georgia calling about my bill"),
                   ("Caller", "i tried it like 23 times on the way home"))
    rules = formfill.detail_rules(lines)
    assert "state" not in rules and "street" not in rules
    lines = _lines(("Agent", "what is the service address"), ("Caller", "it is 12 oak way in georgia"))
    rules = formfill.detail_rules(lines)
    assert rules["state"] == "GA" and rules["street"] == "12 Oak Way", "near address words they still count"
    # A model answer the call supports is not replaced by a rule that found someone or somewhere else ...
    text = ("Caller: my name is maria lopez\nAgent: thank you maria\nCaller: i live at 4120 maple street in texas\n"
            "Caller: my sister spelled it out to me last name k i m")
    fields = [f for f in pol.FORM_EXAMPLE if f["key"] in ("caller_name", "street_address", "state")]
    out = formfill.apply_rules(fields, {"caller_name": "Maria Lopez", "street_address": "4120 Maple Street", "state": "TX"},
                               {"name": "Kim", "street": "77 Sunset Boulevard", "state": "FL"}, text)
    assert out == {"caller_name": "Maria Lopez", "street_address": "4120 Maple Street", "state": "TX"}
    # ... but a correction of it (the same name spelled, the same house with its apartment, a state said with the ZIP) wins.
    out = formfill.apply_rules(fields, {"caller_name": "Maria Lopez", "street_address": "4120 Maple Street", "state": "TX"},
                               {"name": "Maria Lopes", "street": "4120 Maple Street Apt 2", "state": "FL", "_clear": {"state"}}, text)
    assert out == {"caller_name": "Maria Lopes", "street_address": "4120 Maple Street Apt 2", "state": "FL"}
    # An answer the call does not say is replaced as before.
    out = formfill.apply_rules(fields, {"caller_name": "John Smith"}, {"name": "Maria Lopez"}, text)
    assert out["caller_name"] == "Maria Lopez"


def test_a_failed_server_fill_keeps_the_good_form_and_a_checked_form_wins(srv, tmp_path, monkeypatch):
    from licsrv.agent2 import askmodel
    from licsrv.ui2 import calls as ui2_calls

    proof = "charged twice on my october bill"
    good = lambda body: {"ask_was_a_refund_raised": {"quote": proof},  # noqa: E731
                         "ask_why_did_they_call": {"quote": proof, "answer": "Charged twice in October"}}
    refund, why = ("Was a refund raised?", "choice", "yes, no"), ("Why did they call?", "text", "")
    owner, k, fill = _server_fill(srv, tmp_path, monkeypatch, good, [refund])

    def shown():
        with SessionLocal() as db:
            ev = db.query(AgentEvent).filter(AgentEvent.type == "call.form").first()
            f = ui2_calls.call_form(db, srv["org_a"], ev.device_id, "call-1")
            return f, {r["label"]: r["value"] for r in f["rows"]}

    assert shown()[1] == {"Was a refund raised?": "yes"}
    monkeypatch.setattr(askmodel, "ask", lambda body: None)
    bodies = fill([why])
    assert bodies[0]["status"] == "failed"
    form, rows = shown()
    assert rows == {"Was a refund raised?": "yes"} and form["status"] == "done", "a failed fill does not hide the good form"
    assert "The last fill on this server failed" in form["note"]
    assert "The last fill on this server failed" in owner.get(f"/calls/{k}").text
    monkeypatch.setattr(askmodel, "ask", good)
    bodies = fill([why])
    assert bodies[0]["fields"] == {"ask_was_a_refund_raised": "yes", "ask_why_did_they_call": "Charged twice in October"}, \
        "the next question builds on the good form, not the failed one"
    # The agent checks the form; a newer model fill from the PC does not replace it ...
    with SessionLocal() as db:
        ev = db.query(AgentEvent).filter(AgentEvent.type == "call.form").first()
        org, dev_id, uid = ev.org_id, ev.device_id, ev.user_id
        form_q = bodies[0]["form"]
        db.add(AgentEvent(id="chk", org_id=org, device_id=dev_id, user_id=uid, type="call.form", ts=4_000_000_000_000,
                          body={"call_id": "call-1", "status": "done", "reviewed": True, "form": form_q,
                                "fields": {"ask_was_a_refund_raised": "no", "ask_why_did_they_call": "Billing question"}}))
        db.add(AgentEvent(id="pc2", org_id=org, device_id=dev_id, user_id=uid, type="call.form", ts=4_000_000_000_001,
                          body={"call_id": "call-1", "status": "done", "reviewed": False, "form": form_q,
                                "fields": {"ask_was_a_refund_raised": "yes", "ask_why_did_they_call": "Something else"}}))
        db.commit()
    form, rows = shown()
    assert form["reviewed"] and rows["Was a refund raised?"] == "no" and rows["Why did they call?"] == "Billing question"
    # ... and a question asked on this server keeps the checked answers, answering only what was asked.
    with SessionLocal() as db:
        for e in db.query(AgentEvent).filter(AgentEvent.id.in_(["chk", "pc2"])):
            e.ts = 1  # back in time, so the server's fill below is the newest
        db.commit()
    bodies = fill([refund])
    assert bodies[0]["checked_kept"] and bodies[0]["fields"]["ask_why_did_they_call"] == "Billing question"
    assert bodies[0]["fields"]["ask_was_a_refund_raised"] == "yes", "the question asked now is answered again"
    form, rows = shown()
    assert rows == {"Why did they call?": "Billing question", "Was a refund raised?": "yes"}


def test_call_form_is_only_for_listed_organisations_and_fails_closed(srv, monkeypatch):
    """Page 5: the Call form belongs to the organisations a deployment lists (LICSRV_CALL_FORM_ORGS); everyone else gets no menu
    item, a 403 on its pages and on the fill request, and no form data on the call page. Nothing is deleted."""
    from licsrv.config import call_form_enabled
    monkeypatch.setattr(settings, "show_call_form", False)
    monkeypatch.setattr(settings, "call_form_orgs", "")
    owner = web(srv, "a@example.com")
    assert not call_form_enabled(srv["org_a"]) and not call_form_enabled(None) and not call_form_enabled("")
    assert 'href="/call-form"' not in owner.get("/policies").text
    assert owner.get("/call-form").status_code == 403
    assert owner.post("/call-form", data={"scope": "org", "action": "inherit"}, follow_redirects=False).status_code in (403, 400)
    assert owner.post("/calls-form/fill", data={"key": "c.x.y"}, follow_redirects=False).status_code == 403
    monkeypatch.setattr(settings, "call_form_orgs", f"other, {srv['org_a']}")
    assert call_form_enabled(srv["org_a"]) and not call_form_enabled("other-not-mine-2")
    assert 'href="/call-form"' in owner.get("/policies").text
    assert owner.get("/call-form").status_code == 200
    monkeypatch.setattr(settings, "call_form_orgs", "someone-else")
    assert owner.get("/call-form").status_code == 403

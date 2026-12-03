"""Policy settings for the speaker (call audio) side and the recording choices: shown in words on the Policies page,
saved from the form, checked, and sent to the PC in the signed policy."""

from licsrv.agent2 import policy as pol
from test_agent2_web import csrf, setup  # noqa: F401  (setup is a fixture)
from test_policy_transcript_recording import level, signed


def test_clean_keeps_only_valid_speaker_and_recording_values():
    got = pol.clean({"settings": {"call_audio": "off", "speaker_noise": "on", "shock_guard": "agent", "record_sides": "agent",
                                  "record_method": "screen", "keep_days": "14"}})["settings"]
    assert got == {"call_audio": "off", "speaker_noise": "on", "shock_guard": "agent", "record_sides": "agent",
                   "record_method": "screen", "keep_days": 14}
    bad = pol.clean({"settings": {"call_audio": "maybe", "record_sides": "left", "record_method": "guess", "keep_days": 99999,
                                  "echo_cancel": "", "exposure_meter": "yes"}})["settings"]
    assert bad == {}, "unknown values are dropped"
    d = pol.defaults([])["settings"]
    assert all(d[k] == "agent" for k in pol.SPEAKER_SETTINGS), "no rule: the agent's switches, as before"
    assert (d["record_sides"], d["record_method"], d["keep_days"]) == ("both", "agent", 0)
    assert pol.show_value("record_sides", "caller") == "Caller only" and pol.show_value("record_method", "voice") == "Caller's voice"


def test_policies_page_sets_speaker_and_recording_rules(setup):
    world, agent, owner = setup
    org = world["org_a"]
    page = owner.get("/policies").text
    for words in ("Speaker (what the agent hears)", "Recording", "Caller noise removal", "Caller background voice removal",
                  "Loud-sound protection", "Listening exposure meter", "Echo removal", "Call audio (clean what the agent hears)",
                  "What is recorded", "Both sides", "Agent only", "Caller only", "How calls are found", "VICIdial screen",
                  "Days call files stay on the PC", "0.3.4"):
        assert words in page, words
    form = {"csrf": csrf(owner, "/policies"), "scope": "org", "s_call_audio": "on", "s_speaker_noise": "off", "s_shock_guard": "on",
            "s_record_sides": "agent", "s_record_method": "voice", "s_keep_days": "7", "app_password": ""}
    owner.post("/policies", data=form, follow_redirects=False)
    stored = level(org, "org", org)
    assert {k: stored[k] for k in ("call_audio", "speaker_noise", "shock_guard", "record_sides", "record_method", "keep_days")} == {
        "call_audio": "on", "speaker_noise": "off", "shock_guard": "on", "record_sides": "agent", "record_method": "voice", "keep_days": 7}
    doc = signed(world, agent)["settings"]
    assert doc["call_audio"] == "on" and doc["speaker_noise"] == "off" and doc["speaker_bvc"] == "agent"
    assert doc["record_sides"] == "agent" and doc["record_method"] == "voice" and doc["keep_days"] == 7

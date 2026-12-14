"""Page 3 and 4 of the client feedback: custom date range on Reports, the Agent Reports table without Max hearing dose and
Errors, the detailed agent report out of the Reports workflow, the footer wording."""
import time as _t
from datetime import datetime, timedelta, timezone

from test_agent2_web import setup, web  # noqa: F401  (setup is a fixture)
from test_ui2_calls import srv  # noqa: F401  (srv is a fixture: the on-prem Admin Server)


def _day(d):
    return d.strftime("%Y-%m-%d")


def _post_calls(agent, days_ago):
    """One call summary on each of these days (12:00 UTC)."""
    now = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)
    evs = []
    for i, n in enumerate(days_ago):
        ts = int((now - timedelta(days=n)).timestamp() * 1000)
        evs.append({"id": f"cr{i}", "seq": i + 1, "type": "call.summary", "ts": ts,
                    "body": {"call_id": f"cr-{i}", "duration_s": 600, "apps": ["x.exe"], "features_pct": {"nc": 100, "bvc": 50, "accent": 0}}})
    agent.call("POST", "/v2/agent/events", {"events": evs})
    return now


def test_custom_range_counts_whole_days_and_both_ends(setup):
    world, agent, owner = setup
    now = _post_calls(agent, [0, 3, 5, 10])
    a, b = _day(now - timedelta(days=5)), _day(now - timedelta(days=3))
    page = owner.get(f"/reports?from={a}&to={b}").text
    csv = owner.get(f"/reports?from={a}&to={b}&export=1")
    assert csv.text.splitlines()[1].split(",")[1] == "2", "the first and the last day are both included, nothing outside"
    assert f'data-from="{a}"' in page and f'data-to="{b}"' in page
    one = _day(now - timedelta(days=3))
    assert owner.get(f"/reports?from={one}&to={one}&export=1").text.splitlines()[1].split(",")[1] == "1", "a single day"
    assert len(owner.get(f"/reports?from={_day(now - timedelta(days=2))}&to={_day(now - timedelta(days=1))}&export=1").text.splitlines()) == 1, "an empty range has no rows"
    assert "clearspeak-report-" + a + "_to_" + b in csv.headers["content-disposition"]


def test_custom_range_errors_fall_back_to_the_default_period(setup):
    world, agent, owner = setup
    _post_calls(agent, [0])
    page = owner.get("/reports?from=2026-12-09&to=2026-12-04").text
    assert "The From date must be on or before the To date." in page
    assert "Enter both dates" in owner.get("/reports?from=2026-12-09").text
    assert "up to 366 days" in owner.get("/reports?from=2020-01-01&to=2026-01-01").text
    assert owner.get("/reports?from=junk&to=junk").status_code == 200
    # default behaviour is unchanged
    assert owner.get("/reports?export=1").text.splitlines()[1].split(",")[1] == "1"
    assert owner.get("/reports?days=30&export=1").status_code == 200


def test_reports_table_has_no_max_hearing_or_errors_and_names_open_the_agent(setup):
    world, agent, owner = setup
    _post_calls(agent, [0])
    page = owner.get("/reports").text
    assert "Voice check before shift" in page and "Pre-shift passed" not in page
    assert "Max hearing dose" not in page and "Errors / warnings</th>" not in page and "/reports/person/" in page  # the name opens the agent's information
    # nothing is deleted: the export keeps its columns and the detailed report is still there, reached from System quality
    head = owner.get("/reports?export=1").text.splitlines()[0]
    assert "max hearing dose %" in head and "errors" in head
    quality = owner.get("/logs?tab=quality").text
    assert "System quality" in quality


def test_footer_wording(srv):
    page = web(srv, "a@example.com").get("/reports").text
    assert "<b>ClearSpeak by CitrusIQ &mdash; Admin Server</b><br>Runs on your network, keeping your call data private and secure." in page
    assert "call data stays here" not in page

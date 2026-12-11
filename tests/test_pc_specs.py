"""Each agent PC's hardware (heartbeat "spec", ClearSpeak 3.7.1): checked against the minimum, shown on Live, the
person report and the PC specs page (with a CSV), worst first; auditors cannot open it."""

from licsrv.agent2 import problems
from licsrv.db import SessionLocal
from licsrv.models import Device
from test_agent2_web import add_signin, setup  # noqa: F401 - the fixture

OLD = {"cpu": "Intel(R) Core(TM) i3-2120 CPU @ 3.30GHz", "cpu_mhz": 3300, "threads": 4, "ram_mb": 4000, "os": "Windows 10 Pro 22H2 build 19045",
       "maker": "Example Corp", "model": "Desk 100", "gpu": "Intel(R) HD Graphics", "disk_free_gb": 1, "disk_total_gb": 120}
GOOD = {"cpu": "12th Gen Intel(R) Core(TM) i5-12400", "cpu_mhz": 2500, "threads": 12, "ram_mb": 16200, "os": "Windows 11 Pro 23H2 build 22631",
        "maker": "Example Corp", "model": "Desk 500", "gpu": "Intel(R) UHD Graphics 730", "disk_free_gb": 300, "disk_total_gb": 476}


def test_intel_generations_from_the_cpu_name():
    names = ["Intel(R) Core(TM) i5-750", "Intel(R) Core(TM) i5-6500", "11th Gen Intel(R) Core(TM) i7-1165G7",
             "12th Gen Intel(R) Core(TM) i5-12400", "Intel(R) Core(TM) i3-2120", "AMD Ryzen 5 5600G"]
    assert [problems.intel_gen(n) for n in names] == [1, 6, 11, 12, 2, 0]


def test_the_minimum_says_what_falls_short():
    assert problems.spec_now({}) is None
    old = problems.spec_now({"spec": OLD})
    assert old["level"] == "bad" and old["verdict"].startswith("Below the minimum")
    assert any("3.9 GB memory" in b for b in old["below"]) and any("2nd-generation" in b for b in old["below"])
    assert any("1 GB free" in b for b in old["below"])
    assert problems.spec_now({"spec": GOOD})["level"] == "good"
    mid = problems.spec_now({"spec": {**GOOD, "threads": 4, "ram_mb": 8000}})
    assert mid["level"] == "ok" and mid["verdict"] == "Meets the minimum"
    assert problems.spec_now({"spec": {**OLD, "cpu": "Intel(R) Celeron(R) N4020", "threads": 2}})["below"][0].startswith("only 2 CPU threads")
    junk = problems.spec_now({"spec": {"cpu": 5, "threads": "x", "ram_mb": None}})
    assert junk["threads"] == 0 and junk["level"] == "ok"


def test_specs_show_on_live_the_person_report_and_the_pc_specs_page(setup):  # noqa: F811
    world, agent, owner = setup
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "1.4.0"})
    assert "Not reported (needs ClearSpeak 3.7.1)" in owner.get("/pcs").text
    agent.call("POST", "/v2/agent/heartbeat", {"state": "ok", "app_version": "3.7.1", "spec": OLD,
                                               "health": {"cpu": 95, "clearspeak_cpu": 12, "ram": 90, "cores": 4}})
    live = owner.get("/live").text
    assert "PC specs" in live and "Below the minimum" in live and "i3-2120" in live
    with SessionLocal() as db:
        uid = db.get(Device, agent.dev).user_id
    assert "Below the minimum" in owner.get(f"/reports/person/{uid}?part=now").text
    page = owner.get("/pcs").text
    assert "1</span> below the minimum" in page and "Windows 10 Pro 22H2" in page and "Overloaded" in page
    csv = owner.get("/pcs?export=1").text
    assert "meets minimum" in csv.splitlines()[0] and ",no," in csv and "i3-2120" in csv
    auditor = add_signin(world, "auditor")
    r = auditor.get("/pcs")
    assert r.status_code in (303, 403) or "i3-2120" not in r.text, "auditors do not see PCs"

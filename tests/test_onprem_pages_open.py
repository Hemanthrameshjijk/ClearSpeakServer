"""Every page of an Admin Server opens for every role without a server error, with the call form on and off, and with a
custom date range: a smoke test over the whole UI (the routes come from the app, so a new page is covered too)."""

import pytest
from fastapi.testclient import TestClient

from licsrv.config import settings
from test_agent2_web import add_signin
from test_ui2_calls import key, seed, srv  # noqa: F401  (srv is a fixture)

SKIP = ("/logout", "/v1/", "/static", "/api/", "/healthz", "/listen/", "/recordings/file", "/logs/file", "/agent/")


def pages(app, p):
    """GET paths of the app, with the {parameters} filled from the seeded data."""
    fill = {"{key:path}": key(p["priya"], "call-1"), "{user_id}": p["priya"]["uid"], "{device_id}": p["priya"]["dev"],
            "{rec_id}": p["rec"]}
    out = set()
    for r in app.routes:
        path = getattr(r, "path", "")
        if "GET" not in (getattr(r, "methods", None) or set()) or path.startswith(SKIP):
            continue
        for k, v in fill.items():
            path = path.replace(k, v)
        if "{" not in path:
            out.add(path)
    return sorted(out)


@pytest.mark.parametrize("call_form", [False, True])
def test_every_page_opens_for_every_role(srv, tmp_path, monkeypatch, call_form):  # noqa: F811
    monkeypatch.setattr(settings, "show_call_form", call_form)
    p = seed(srv, tmp_path)
    owner = TestClient(srv["app"])
    owner.post("/login", data={"email": "a@example.com", "password": "correct horse battery"})
    who = {"owner": owner, "admin": add_signin(srv, "admin"), "supervisor": add_signin(srv, "supervisor", teams=[p["billing"]]),
           "auditor": add_signin(srv, "auditor")}
    paths = pages(srv["app"], p)
    assert "/technical" in paths and "/reports" in paths and "/calls" in paths
    extra = [f"/calls/{key(p['ravi'], 'call-3')}", f"/calls/{key(p['ravi'], 'call-4')}", "/calls?short=1&days=30",
             "/reports?from=2026-01-01&to=2026-01-31", "/reports?from=2026-02-01&to=2026-01-01", "/reports?days=1&short=1",
             f"/reports/person/{p['priya']['uid']}?from=2026-01-01&to=2026-12-31&by=week",
             f"/technical/{p['priya']['uid']}?from=2026-01-01&to=2026-12-31", "/technical/errors?days=30&level=bad",
             "/logs?tab=quality", "/logs?tab=files", "/audit?from=2026-01-01&to=2026-12-31"]
    bad = []
    for role, c in who.items():
        for path in paths + extra:
            r = c.get(path, follow_redirects=False)
            if r.status_code >= 500:
                bad.append(f"{role} {path}: {r.status_code}")
    assert not bad, "\n".join(bad)

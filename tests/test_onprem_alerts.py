"""An Admin Server whose plan ended: one alert that says why and when agents stop (not three), and no "Billing page"."""

import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from licsrv import keys, service
from licsrv.db import SessionLocal
from licsrv.models import CloudLink, Org
from licsrv.onprem import link

from test_ui2_control import server  # noqa: F401 - the `server` fixture (an Admin Server with three PCs)

DAY = 86400


def test_one_alert_for_a_plan_that_ended(server, monkeypatch):  # noqa: F811
    world = server["world"]
    now = int(time.time())
    ended = datetime.now(timezone.utc) - timedelta(days=2)
    with SessionLocal() as db:
        db.get(Org, world["org_a"]).paid_until = ended
        db.add(CloudLink(id=1, status="expired", org_id=world["org_a"], last_checkin_at=datetime.now(timezone.utc), cert_exp=ended))
        db.commit()
    signer = link.ServerSigner(keys.generate_provider(), ["chain"], int(ended.timestamp()), "expired", paid_until=int(ended.timestamp()),
                               checked_at=now)
    monkeypatch.setattr(server["app"].state, "keys", signer)
    page = server["owner"].get("/alerts").text
    assert page.count("Cannot make licences") == 1 and "The plan ended on" in page and "Agents keep working until" in page
    assert "could not reach ClearSpeak Cloud" not in page
    for other in ("Has ended", "Server certificate ended", "Cloud link · Expired"):
        assert other not in page, other


def test_an_admin_server_does_not_send_people_to_a_billing_page(world, monkeypatch):
    monkeypatch.setattr(service, "mode", "onprem")
    with SessionLocal() as db:
        org = db.get(Org, world["org_a"])
        org.paid_until = datetime.now(timezone.utc) - timedelta(days=1)
        with pytest.raises(HTTPException) as e:
            service.check_can_issue(db, org, ["nc"], 30)
    assert "Plan and licence page" in e.value.detail and "Billing" not in e.value.detail

"""The small web setup (ClearSpeak-WebSetup.exe) downloads an uploaded version by its SHA-256: public, one exact file."""

import hashlib

from licsrv.agent2.models import Release
from licsrv.db import SessionLocal
from test_agent2_web import setup  # noqa: F401  (a fixture)


def test_the_web_setup_downloads_an_uploaded_version_by_its_hash(setup, tmp_path):  # noqa: F811
    world, agent, owner = setup
    body = b"fake msi bytes for the test"
    path = tmp_path / "ClearSpeak-9.9.9.msi"
    path.write_bytes(body)
    sha = hashlib.sha256(body).hexdigest()
    with SessionLocal() as db:
        db.add(Release(org_id=world["org_a"], version="9.9.9", ring="off", path=str(path), filename="ClearSpeak-9.9.9.msi", sha256=sha, size=len(body)))
        db.commit()
    owner.cookies.clear()  # no sign-in: the setup runs before the PC is set up
    r = owner.get(f"/v2/install/{sha.upper()}")
    assert r.status_code == 200 and r.content == body, "found by its hash, also not yet offered to a ring"
    assert "ClearSpeak-9.9.9.msi" in r.headers["content-disposition"]
    assert owner.get(f"/v2/install/{'0' * 64}").status_code == 404, "an unknown hash"
    assert owner.get("/v2/install/../../etc").status_code == 404
    assert owner.get("/v2/install/not-a-hash").status_code == 404
    path.unlink()
    assert owner.get(f"/v2/install/{sha}").status_code == 404, "the file is gone"

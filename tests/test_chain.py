"""The licence chain: root key -> (cloud key) -> Admin Server key -> token. The app has the Rust twin of verify_token."""

import time

import pytest

from licsrv import keys, tokens

DAY = 86400
PC = {"guid": "11111111-aaaa-bbbb-cccc-000000000001", "bios": "SN-A-0001", "cpu": "BFEBFBFF000906EA"}
DEVS = tokens.parse_device_code(tokens.make_device_code(PC))
NOW = int(time.time())


def key_b64(p):
    return tokens.b64e(p.public_key())


def org_cert(issuer, holder, *, org="org-1", feat=("accent", "nc"), iat=NOW - DAY, exp=NOW + 30 * DAY, tdays=90):
    return tokens.build_cert(tokens.Cert(kind="org", key=key_b64(holder), iat=iat, exp=exp, org=org, orgname="Acme", feat=list(feat), seats=10, tdays=tdays), issuer.sign)


def cloud_cert(root, cloud, *, iat=NOW - DAY, exp=NOW + 365 * DAY):
    return tokens.build_cert(tokens.Cert(kind="cloud", key=key_b64(cloud), iat=iat, exp=exp), root.sign)


def token(signer, chain, *, org="org-1", feat=("nc",), iat=NOW, days=30):
    p = tokens.Payload(lid="l1", org=org, uid="u1", name="Asha", dev=DEVS, feat=sorted(feat), iat=iat, exp=iat + days * DAY)
    return tokens.build_token(p, signer.sign, chain)


@pytest.fixture()
def k():
    return {n: keys.generate_provider() for n in ("root", "cloud", "server", "other")}


def check(tok, root):
    return tokens.verify_token(tok, root.public_key(), DEVS, NOW)


def test_root_signed_tokens_still_work_and_have_no_chain(k):
    t = token(k["root"], [])
    assert "oc" not in tokens.b64d(t.split(".")[1]).decode()
    assert check(t, k["root"]).name == "Asha"


def test_admin_server_token_with_org_certificate(k):
    chain = [org_cert(k["root"], k["server"])]
    p = check(token(k["server"], chain), k["root"])
    assert p.oc == chain


def test_admin_server_under_the_cloud_key(k):
    chain = [cloud_cert(k["root"], k["cloud"]), org_cert(k["cloud"], k["server"])]
    assert check(token(k["server"], chain), k["root"]).org == "org-1"


def test_cloud_key_signs_tokens_itself(k):
    assert check(token(k["cloud"], [cloud_cert(k["root"], k["cloud"])]), k["root"]).uid == "u1"


def test_a_server_key_without_its_certificate_is_refused(k):
    with pytest.raises(tokens.TokenError, match="bad signature"):
        check(token(k["server"], []), k["root"])


def test_certificate_from_another_root_is_refused(k):
    with pytest.raises(tokens.TokenError, match="bad certificate"):
        check(token(k["server"], [org_cert(k["other"], k["server"])]), k["root"])


def test_someone_elses_certificate_does_not_cover_my_key(k):
    with pytest.raises(tokens.TokenError, match="bad signature"):
        check(token(k["other"], [org_cert(k["root"], k["server"])]), k["root"])


def test_token_must_stay_inside_the_certificate(k):
    chain = [org_cert(k["root"], k["server"])]
    with pytest.raises(tokens.TokenError, match="not allowed"):
        check(token(k["server"], chain, org="org-2"), k["root"])
    with pytest.raises(tokens.TokenError, match="not allowed"):
        check(token(k["server"], chain, feat=("bvc",)), k["root"])
    with pytest.raises(tokens.TokenError, match="not allowed"):
        check(token(k["server"], chain, days=120), k["root"])


def test_token_made_after_the_certificate_ended_is_refused(k):
    chain = [org_cert(k["root"], k["server"], iat=NOW - 60 * DAY, exp=NOW - 2 * DAY)]
    with pytest.raises(tokens.TokenError, match="bad certificate"):
        check(token(k["server"], chain), k["root"])


def test_token_made_while_certificate_was_valid_keeps_working(k):
    """Agents are not cut off when the Admin Server's certificate runs out; only new tokens stop."""
    chain = [org_cert(k["root"], k["server"], iat=NOW - 60 * DAY, exp=NOW - 2 * DAY)]
    assert check(token(k["server"], chain, iat=NOW - 5 * DAY), k["root"])


def test_an_org_certificate_cannot_sign_another_certificate(k):
    chain = [org_cert(k["root"], k["server"]), org_cert(k["server"], k["other"])]
    with pytest.raises(tokens.TokenError, match="bad certificate"):
        check(token(k["other"], chain), k["root"])


def test_edited_certificate_is_refused(k):
    cert = org_cert(k["root"], k["server"])
    head, body, sig = cert.split(".")
    forged = ".".join([head, tokens.b64e(tokens.b64d(body).replace(b'"seats":10', b'"seats":99')), sig])
    with pytest.raises(tokens.TokenError, match="bad certificate"):
        check(token(k["server"], [forged]), k["root"])


def test_chained_provider_signs_with_its_chain(k):
    chain = [org_cert(k["root"], k["server"])]
    signer = keys.Chained(k["server"], chain)
    assert keys.chain_of(signer) == chain and keys.chain_of(k["root"]) == []

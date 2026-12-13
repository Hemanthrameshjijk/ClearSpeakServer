"""An on-prem Admin Server's link to ClearSpeak Cloud.

* The server has its own Ed25519 key (`server.key`, encrypted like the Cloud's signing key). The private half never
  leaves the server.
* Activation trades a one-time code from ClearSpeak for an org certificate; a signed check-in (every
  LICSRV_SERVER_CHECKIN_HOURS) renews it and sends seat counts and health. Nothing else about the customer leaves.
* Licenses for agents are signed with the server key and carry the certificate chain, so the app can check them.
* Air-gapped: `offline_request()` makes a signed file to carry to the Cloud portal; `offline_import()` reads the answer.

The local organisation row has the same id as the customer's organisation in the Cloud, because the certificate names
that id and every token must carry it."""

from __future__ import annotations

import json
import logging
import platform
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import keys, service, tokens
from ..config import settings
from ..models import AdminUser, CloudLink, Device, License, Org, User

VERSION = "1.0.0"


class NotActivated(RuntimeError):
    """This Admin Server cannot sign licenses now (not activated, certificate ended, or switched off by ClearSpeak)."""


class LinkError(RuntimeError):
    pass


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


class ServerSigner(keys.Chained):
    """The server key plus the chain from the last check-in. Refuses to sign (NotActivated) without a certificate that is
    still valid: a token made after it ends would be refused by every app."""

    def __init__(self, inner: keys.KeyProvider, chain: list[str], cert_exp: int = 0, status: str = "new"):
        super().__init__(inner, chain)
        self.cert_exp = cert_exp
        self.status = status

    def update(self, chain: list[str], cert_exp: int, status: str) -> None:
        self.chain, self.cert_exp, self.status = list(chain), cert_exp, status

    def problem(self) -> str:
        if self.status == "revoked":
            return "ClearSpeak switched this Admin Server off. Contact ClearSpeak support."
        if not self.chain:
            return "This Admin Server is not activated yet. Open Setup and enter the activation code from ClearSpeak."
        if self.cert_exp <= time.time():
            return ("This Admin Server could not reach ClearSpeak Cloud for too long, so it cannot make new licenses. "
                    "Agents keep working on the licenses they have. Check the internet connection, or renew by file on the Plan page.")
        return ""

    def sign(self, data: bytes) -> bytes:
        p = self.problem()
        if p:
            raise NotActivated(p)
        return super().sign(data)


def load_server_key(path, passphrase: str) -> keys.KeyProvider:
    """Opens the server key, making it on the first start."""
    if not path.exists():
        keys.write_encrypted_key(path, passphrase)
    return keys.load_encrypted_key(path, passphrase)


def get_link(db: Session) -> CloudLink:
    link = db.get(CloudLink, 1)
    if link is None:
        link = CloudLink(id=1, cloud_url=settings.cloud_url, chain=[], entitlement={})
        db.add(link)
        db.flush()
    return link


def make_signer(db: Session, inner: keys.KeyProvider) -> ServerSigner:
    link = get_link(db)
    db.commit()
    exp = int(_aware(link.cert_exp).timestamp()) if link.cert_exp else 0
    return ServerSigner(inner, link.chain or [], exp, link.status)


def _root_key() -> bytes:
    if not settings.expected_public_key:
        raise LinkError("LICSRV_EXPECTED_PUBLIC_KEY (ClearSpeak's root public key) is not set.")
    return bytes.fromhex(settings.expected_public_key.strip())


def apply_reply(db: Session, signer: ServerSigner, reply: dict) -> CloudLink:
    """Stores what the Cloud answered. A chain is only accepted if it really leads from ClearSpeak's root key to this
    server's own key (a fake Cloud cannot hand out a certificate the app would reject, or one for another key)."""
    link = get_link(db)
    status = str(reply.get("status", ""))
    ent = reply.get("entitlement") or {}
    if status == "active":
        chain = reply.get("chain") or []
        try:
            leaf, last, org_cert = tokens.resolve_chain(chain, _root_key())
        except tokens.TokenError:
            raise LinkError("ClearSpeak Cloud sent a certificate that does not check out. Nothing was changed.") from None
        if leaf != signer.public_key() or org_cert is None or org_cert.org != ent.get("org_id"):
            raise LinkError("ClearSpeak Cloud sent a certificate for another server. Nothing was changed.")
        link.chain = list(chain)
        link.cert_exp = datetime.fromtimestamp(org_cert.exp, timezone.utc)
        ent = dict(ent, features=sorted(org_cert.feat), seats=org_cert.seats, token_days=org_cert.tdays)
    link.status = status or link.status
    if reply.get("deployment_id"):
        link.deployment_id = str(reply["deployment_id"])
    link.entitlement = ent
    link.message = str(reply.get("message", ""))[:500]
    link.last_checkin_at = datetime.now(timezone.utc)
    link.last_error = ""
    if ent.get("org_id"):
        link.org_id = ent["org_id"]
        _sync_org(db, ent)
    db.commit()
    exp = int(_aware(link.cert_exp).timestamp()) if link.cert_exp else 0
    signer.update(link.chain or [], exp, link.status)
    return link


def _sync_org(db: Session, ent: dict) -> None:
    """The one local organisation follows the Cloud's entitlement (seats, features, paid-until)."""
    org = db.get(Org, ent["org_id"])
    if org is None:
        org = Org(id=ent["org_id"], name=ent.get("name") or "My organisation", edition="onprem", features=[], seats=0)
        db.add(org)
    if ent.get("name"):
        clash = db.scalar(select(Org).where(Org.name == ent["name"], Org.id != org.id))
        if not clash:
            org.name = ent["name"]
    org.edition = "onprem"
    org.seats = int(ent.get("seats", org.seats or 0))
    org.pending_seats, org.pending_from = None, None
    org.features = sorted(ent.get("features") or org.features or [])
    org.token_days = int(ent.get("token_days", org.token_days or 90))
    org.status = "active" if ent.get("status", "active") == "active" else "suspended"
    if ent.get("paid_until"):
        org.paid_until = datetime.fromisoformat(ent["paid_until"])
    db.flush()


def _post(url: str, body: bytes, headers: dict | None = None) -> dict:
    # A named User-Agent: Cloudflare in front of the Cloud refuses Python's default one ("Python-urllib", error 1010).
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": f"ClearSpeak-AdminServer/{VERSION}", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("detail", "")
        except (ValueError, AttributeError):
            detail = ""
        raise LinkError(detail or f"ClearSpeak Cloud answered {e.code}.") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        # The technical reason goes to the server log; the person reading the portal gets a sentence they can act on.
        logging.getLogger("licsrv.link").warning("Cannot reach ClearSpeak Cloud at %s: %s", url, getattr(e, "reason", e))
        raise LinkError("ClearSpeak Cloud could not be reached. Check that this server is connected to the internet "
                        "and that the Cloud address is correct. The server keeps working with its current certificate.") from None


def _cloud(link: CloudLink) -> str:
    url = (link.cloud_url or settings.cloud_url).rstrip("/")
    if not (url.startswith("https://") or url.startswith("http://127.0.0.1") or url.startswith("http://localhost")):
        raise LinkError("The ClearSpeak Cloud address must start with https://")
    return url


def activate(db: Session, signer: ServerSigner, code: str, cloud_url: str | None = None, post=_post) -> CloudLink:
    link = get_link(db)
    if cloud_url:
        link.cloud_url = cloud_url.strip().rstrip("/")
    body = {"code": code, "server_pubkey": tokens.b64e(signer.public_key()), "hostname": socket.gethostname()[:200], "version": VERSION}
    reply = post(_cloud(link) + "/v1/server/activate", json.dumps(body).encode())
    return apply_reply(db, signer, reply)


def report(db: Session, org_id: str) -> dict:
    seen = datetime.now(timezone.utc) - timedelta(hours=settings.agent_checkin_hours * 2)
    return {
        "seats_used": service.seats_used(db, org_id) if org_id else 0,
        "users": db.scalar(select(func.count()).select_from(User).where(User.active.is_(True))) or 0,
        "devices_online": db.scalar(select(func.count()).select_from(Device).where(Device.status == "active", Device.last_seen_at > seen)) or 0,
        "health": {"os": platform.platform()[:60], "python": platform.python_version(), "db": settings.database_url.split(":", 1)[0],
                   "licenses": db.scalar(select(func.count()).select_from(License)) or 0,
                   "admins": db.scalar(select(func.count()).select_from(AdminUser)) or 0},
    }


def _signed_request(db: Session, signer: ServerSigner) -> tuple[bytes, str]:
    link = get_link(db)
    if not link.deployment_id:
        raise LinkError("This Admin Server is not activated yet.")
    # The Cloud refuses a request no newer than the last one (replays), so two in the same second must still differ.
    ts = max(int(time.time()), (link.last_ts or 0) + 1)
    link.last_ts = ts
    db.commit()
    body = {"deployment_id": link.deployment_id, "ts": ts, "version": VERSION, **report(db, link.org_id)}
    raw = json.dumps(body, separators=(",", ":")).encode()
    # Signed with the server key itself: not `signer.sign`, which refuses once the certificate has ended (and the
    # check-in is exactly how it gets a new one).
    return raw, tokens.b64e(signer._inner.sign(raw))


def checkin(db: Session, signer: ServerSigner, post=_post) -> CloudLink:
    link = get_link(db)
    try:
        raw, sig = _signed_request(db, signer)
        reply = post(_cloud(link) + "/v1/server/checkin", raw, {"X-Signature": sig})
        return apply_reply(db, signer, reply)
    except LinkError as e:
        db.rollback()
        link = get_link(db)
        link.last_error = str(e)[:500]
        db.commit()
        raise


def offline_request(db: Session, signer: ServerSigner) -> str:
    """A renewal request to carry to the Cloud portal (air-gapped sites)."""
    raw, sig = _signed_request(db, signer)
    return "CLNREQ1." + tokens.b64e(json.dumps({"body": tokens.b64e(raw), "sig": sig}).encode())


def offline_import(db: Session, signer: ServerSigner, text: str) -> CloudLink:
    t = text.strip()
    if not t.startswith("CLNRSP1."):
        raise LinkError("That is not a ClearSpeak renewal answer (it starts with CLNRSP1.).")
    try:
        reply = json.loads(tokens.b64d(t[len("CLNRSP1."):]))
    except ValueError:
        raise LinkError("That renewal answer is damaged. Copy it again.") from None
    return apply_reply(db, signer, reply)


def start_thread(session_factory, signer: ServerSigner) -> threading.Thread:
    """Checks in at start and every LICSRV_SERVER_CHECKIN_HOURS; after a failure, again within the hour."""

    def run():
        time.sleep(10)
        while True:
            wait = settings.server_checkin_hours * 3600
            try:
                with session_factory() as db:
                    if get_link(db).deployment_id:
                        checkin(db, signer)
            except Exception as e:  # noqa: BLE001 - keep the loop alive; the error is stored on the link
                print(f"ClearSpeak Cloud check-in failed: {e}", flush=True)
                wait = 3600
            time.sleep(wait)

    t = threading.Thread(target=run, name="cloud-checkin", daemon=True)
    t.start()
    return t

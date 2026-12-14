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


class OrgMismatch(LinkError):
    """The Cloud's answer is for another organisation than the one this server already belongs to."""

    def __init__(self, text: str, reply: dict, org_name: str):
        super().__init__(text)
        self.reply, self.org_name = reply, org_name


MOVE_MINUTES = 15  # how long a refused answer for another organisation waits for the owner to confirm the move
_PENDING_MOVE: dict = {}  # {"reply": ..., "at": time, "org": name}: the code is used up at the Cloud, so it is kept here


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


# After the server's certificate ends (the plan ended, or no Cloud check-in for cert_days), its agents keep working
# this long: the sign-in tokens handed out in the certificate's last days run until then (the app accepts a token made
# while the certificate was valid, however long it lasts within the certificate's token days), and the heartbeat and
# the rules keep working. Before, every PC stopped 0-3 days after the certificate ended.
CERT_GRACE_DAYS = 14
WARN_DAYS = 7  # the Plan page warns this long before the certificate ends


def _day(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%d %b %Y")


class ServerSigner(keys.Chained):
    """The server key plus the chain from the last check-in. Refuses to sign (NotActivated) without a certificate that is
    still valid: a token made after it ends would be refused by every app."""

    def __init__(self, inner: keys.KeyProvider, chain: list[str], cert_exp: int = 0, status: str = "new", paid_until: int = 0,
                 checked_at: int = 0):
        super().__init__(inner, chain)
        self.cert_exp = cert_exp
        self.status = status
        self.paid_until = paid_until  # from the last entitlement: why the certificate ended (plan, or no check-in)
        self.checked_at = checked_at  # the last check-in that worked

    def update(self, chain: list[str], cert_exp: int, status: str, paid_until: int | None = None, checked_at: int | None = None) -> None:
        self.chain, self.cert_exp, self.status = list(chain), cert_exp, status
        if paid_until is not None:
            self.paid_until = paid_until
        if checked_at is not None:
            self.checked_at = checked_at

    def agents_stop_at(self) -> int:
        """When this server's agents stop if the certificate is not renewed (0 = not activated or switched off)."""
        if self.status == "revoked" or not self.chain or not self.cert_exp:
            return 0
        return self.cert_exp + CERT_GRACE_DAYS * 86400

    def _why_ended(self) -> str:
        if self.paid_until and self.paid_until <= self.cert_exp + 3600:
            return (f"The plan ended on {_day(self.paid_until)}, so this Admin Server's certificate ended and it cannot make new "
                    "licences. Renew the plan with ClearSpeak, then press Check in now on the Plan page.")
        since = f" since {_day(self.checked_at)}" if self.checked_at else ""
        return (f"This Admin Server has not reached ClearSpeak Cloud{since}, so its certificate ended on {_day(self.cert_exp)} and it "
                "cannot make new licences. Check the internet connection and press Check in now, or renew by file on the Plan page.")

    def problem(self) -> str:
        if self.status == "revoked":
            return "ClearSpeak switched this Admin Server off. Contact ClearSpeak support."
        if not self.chain:
            return "This Admin Server is not activated yet. Open Setup and enter the activation code from ClearSpeak."
        now = time.time()
        if self.cert_exp <= now:
            stop = self.agents_stop_at()
            if stop > now:
                return (f"{self._why_ended()} Agents keep working until {_day(stop)}; then ClearSpeak stops on their PCs until "
                        "this server has a certificate again.")
            return f"{self._why_ended()} Agents have stopped: ClearSpeak works on their PCs again once this server has a certificate."
        return ""

    def warning(self) -> str:
        """The certificate is still valid but ends within WARN_DAYS (it renews at each Cloud check-in)."""
        now = time.time()
        if self.problem() or self.cert_exp - now > WARN_DAYS * 86400:
            return ""
        why = (f"the plan ends on {_day(self.paid_until)}" if self.paid_until and self.paid_until <= self.cert_exp + 3600 else
               "it renews only when this server checks in with ClearSpeak Cloud")
        return (f"This Admin Server's certificate ends on {_day(self.cert_exp)} ({why}). If it is not renewed, new licences cannot be "
                f"made from then, and agents stop on {_day(self.agents_stop_at())}.")

    def sign(self, data: bytes) -> bytes:
        p = self.problem()
        if p:
            raise NotActivated(p)
        return super().sign(data)

    def sign_for_agents(self, data: bytes) -> bytes:
        """Signs what keeps agents running without making a licence (their rules, an update manifest; checked with the
        server key itself, not the certificate): also in the CERT_GRACE_DAYS after the certificate ended."""
        if self.agents_stop_at() > time.time():
            return self._inner.sign(data)
        return self.sign(data)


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


def _paid_until(ent: dict | None) -> int:
    try:
        d = datetime.fromisoformat(str((ent or {}).get("paid_until") or ""))
    except ValueError:
        return 0
    return int(_aware(d).timestamp())


def make_signer(db: Session, inner: keys.KeyProvider) -> ServerSigner:
    link = get_link(db)
    db.commit()
    exp = int(_aware(link.cert_exp).timestamp()) if link.cert_exp else 0
    seen = int(_aware(link.last_checkin_at).timestamp()) if link.last_checkin_at else 0
    return ServerSigner(inner, link.chain or [], exp, link.status, _paid_until(link.entitlement), seen)


def _root_key() -> bytes:
    if not settings.expected_public_key:
        raise LinkError("LICSRV_EXPECTED_PUBLIC_KEY (ClearSpeak's root public key) is not set.")
    return bytes.fromhex(settings.expected_public_key.strip())


def apply_reply(db: Session, signer: ServerSigner, reply: dict, allow_move: bool = False) -> CloudLink:
    """Stores what the Cloud answered. A chain is only accepted if it really leads from ClearSpeak's root key to this
    server's own key (a fake Cloud cannot hand out a certificate the app would reject, or one for another key).

    An answer for another organisation than the one this server already has is refused (OrgMismatch) unless
    `allow_move`: the server's people, admins and licences belong to its organisation, and tokens made under another
    organisation's certificate would be refused by every app (a wrong code pasted stopped every PC)."""
    link = get_link(db)
    status = str(reply.get("status", ""))
    ent = reply.get("entitlement") or {}
    new_org = str(ent.get("org_id") or "")
    if link.org_id and new_org and new_org != link.org_id and not allow_move:
        mine = db.get(Org, link.org_id)
        here = mine.name if mine else "the one it has"
        name = str(ent.get("name") or "another organisation")
        raise OrgMismatch(f"This activation code is for {name}, but this Admin Server belongs to {here}. Nothing was changed. "
                          f"To move this server and all its agents to {name}, tick the box below and press Activate again; "
                          "otherwise ask ClearSpeak for the right code.", reply, name)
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
        old = link.org_id
        link.org_id = ent["org_id"]
        if old and old != link.org_id and (prev := db.get(Org, old)) is not None:
            prev.name = f"{prev.name} (before the move)"[:200]  # names are unique; the new one may be the same
            db.flush()
        _sync_org(db, ent)
        if old and old != link.org_id:  # a move the owner confirmed: everything here now belongs to the new organisation
            _move_org(db, old, link.org_id)
    db.commit()
    exp = int(_aware(link.cert_exp).timestamp()) if link.cert_exp else 0
    signer.update(link.chain or [], exp, link.status, _paid_until(link.entitlement), int(link.last_checkin_at.timestamp()))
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


# Tables of the Cloud's own (empty on an Admin Server) or kept as they are.
_NOT_MOVED = {"orgs", "cloud_link", "deployments", "server_activation_codes", "payments"}


def _move_org(db: Session, old: str, new: str) -> None:
    """Every row of organisation `old` (people, admins, licences, PCs, rules, events...) now belongs to `new`."""
    from sqlalchemy import update

    from ..db import Base
    from ..agent2 import models as _agent2  # noqa: F401 - its tables must be known to Base

    db.flush()
    for table in Base.metadata.sorted_tables:
        if table.name not in _NOT_MOVED and "org_id" in table.c:
            db.execute(update(table).where(table.c.org_id == old).values(org_id=new))
    pol = Base.metadata.tables.get("policies")
    if pol is not None:
        db.execute(update(pol).where(pol.c.scope == "org", pol.c.scope_id == old).values(scope_id=new))
    gone = db.get(Org, old)
    if gone is not None:
        gone.status = "suspended"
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
    _PENDING_MOVE.clear()
    try:
        return apply_reply(db, signer, reply)
    except OrgMismatch as e:
        _PENDING_MOVE.update(reply=e.reply, at=time.time(), org=e.org_name)
        raise


def pending_move() -> str:
    """The organisation a refused activation would move this server to, while the owner may still confirm it."""
    if _PENDING_MOVE and time.time() - _PENDING_MOVE["at"] < MOVE_MINUTES * 60:
        return _PENDING_MOVE["org"]
    return ""


def confirm_move(db: Session, signer: ServerSigner) -> CloudLink:
    """The owner confirmed: apply the answer refused a moment ago (the code itself is used up at the Cloud)."""
    if not pending_move():
        _PENDING_MOVE.clear()
        raise LinkError("The answer for the other organisation is no longer here. Ask ClearSpeak for a new activation code.")
    reply = _PENDING_MOVE["reply"]
    _PENDING_MOVE.clear()
    return apply_reply(db, signer, reply, allow_move=True)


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

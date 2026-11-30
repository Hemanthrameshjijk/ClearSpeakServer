"""Token v1 and Device Code: the exact formats the ClearNAI app (Rust, `crates/license`) verifies.

Token:       CLNAI1.<base64url payload>.<base64url signature>      (no padding)
Payload:     compact JSON, signed as the exact bytes carried in the token (no canonicalisation needed)
Device Code: base32 of the truncated hash of each hardware component, grouped 4-4-4-...  (see docs/token-spec.md)
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PREFIX = "CLNAI1."
FEATURES = ("nc", "bvc", "accent")

# Order matters: index in the Device Code and in the token's `dev` list.
COMPONENTS = ("guid", "bios", "cpu", "disk")
STRONG = frozenset({0, 1, 3})  # guid, bios, disk can identify a PC on their own; the CPU id is shared by identical models
REQUIRED_COMPONENTS = 3  # guid, bios, cpu; disk is optional
HASH_BYTES = 5  # 40 bits per component = 8 base32 characters


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def component_hash(name: str, raw: str | None) -> str:
    """8-character base32 hash of one hardware value. Missing or placeholder values give the UNKNOWN hash."""
    value = (raw or "").strip().lower()
    if value in PLACEHOLDERS:
        value = "unknown"
    digest = hashlib.sha256(f"clearnai-device-v1|{name}|{value}".encode("utf-8")).digest()[:HASH_BYTES]
    return base64.b32encode(digest).decode("ascii")


# Values some PC makers leave in the BIOS; they identify nothing, so they are treated as unknown.
PLACEHOLDERS = frozenset(
    {"", "unknown", "none", "n/a", "na", "default string", "to be filled by o.e.m.", "system serial number", "0", "123456789", "0123456789", "00000000", "ffffffff", "not specified", "not applicable"}
)


def unknown_hash(name: str) -> str:
    return component_hash(name, "unknown")


def make_device_code(components: dict[str, str | None]) -> str:
    """The Device Code the app shows: guid, bios, cpu (and disk if present), 8 characters each, grouped in fours."""
    names = [n for n in COMPONENTS if n != "disk" or components.get("disk") is not None]
    flat = "".join(component_hash(n, components.get(n)) for n in names)
    return "-".join(flat[i : i + 4] for i in range(0, len(flat), 4))


_CODE_RE = re.compile(r"^[A-Z2-7]{24}([A-Z2-7]{8})?$")


class DeviceCodeError(ValueError):
    pass


def parse_device_code(code: str) -> list[str]:
    """Device Code -> list of 3 (or 4) component hashes. Raises DeviceCodeError if it is not a valid code."""
    flat = re.sub(r"[\s-]+", "", code).upper()  # however it was typed: with dashes, spaces or none
    if not _CODE_RE.match(flat):
        raise DeviceCodeError("That is not a valid Device Code (it has 24 or 32 letters and digits in groups of four).")
    parts = [flat[i : i + 8] for i in range(0, len(flat), 8)]
    if parts[0] == unknown_hash("guid"):
        raise DeviceCodeError("This Device Code has no machine ID, so it cannot identify the PC. Ask for a new code.")
    return parts


def match_devices(token_devs: list[str], current: list[str], minimum: int) -> bool:
    """At least `minimum` components agree, and at least one of them is a strong one. Unknown components never match."""
    matches = 0
    strong = 0
    for i, (a, b) in enumerate(zip(token_devs, current)):
        if a == b and a != unknown_hash(COMPONENTS[i]):
            matches += 1
            if i in STRONG:
                strong += 1
    return matches >= minimum and strong >= 1


@dataclass
class Payload:
    lid: str
    org: str
    uid: str
    name: str
    dev: list[str]
    feat: list[str]
    iat: int
    exp: int
    min: int = 2
    v: int = 1
    email: str = ""  # optional: shown in the app; left out of the token when empty
    orgname: str = ""  # optional: the organisation's name, shown in the app
    lend: int = 0  # optional: when the license itself ends (unix s). Online licenses get a short `exp`, renewed at each check-in.
    oc: list[str] = field(default_factory=list)  # optional: certificate chain when an Admin Server or a Cloud key signed it

    def to_bytes(self) -> bytes:
        d = {
            "v": self.v, "lid": self.lid, "org": self.org, "uid": self.uid, "name": self.name,
            "dev": self.dev, "min": self.min, "feat": self.feat, "iat": self.iat, "exp": self.exp,
        }
        if self.email:
            d["email"] = self.email
        if self.orgname:
            d["orgname"] = self.orgname
        if self.lend:
            d["lend"] = self.lend
        if self.oc:
            d["oc"] = list(self.oc)
        return json.dumps(d, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def build_token(payload: Payload, sign, chain: list[str] | tuple = ()) -> str:
    """`sign` is a callable bytes -> 64-byte Ed25519 signature (a KeyProvider.sign). `chain`: the certificates that
    lead from the root key to the signing key (empty when the root key itself signs)."""
    if chain:
        payload.oc = list(chain)
    body = payload.to_bytes()
    return f"{PREFIX}{b64e(body)}.{b64e(sign(body))}"


class TokenError(ValueError):
    pass


def _split(text: str, prefix: str) -> tuple[bytes, bytes]:
    t = text.strip()
    if not t.startswith(prefix) or t.count(".") != 2:
        raise TokenError("malformed")
    _, body_b64, sig_b64 = t.split(".")
    try:
        return b64d(body_b64), b64d(sig_b64)
    except ValueError:
        raise TokenError("malformed") from None


def _check_sig(public_key: bytes, sig: bytes, body: bytes, error: str) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig, body)
    except (InvalidSignature, ValueError):
        raise TokenError(error) from None


# ---- certificates: the licence chain -------------------------------------------------------------------------
# CLNCRT1.<base64url payload>.<base64url signature>. The root key (its public half is built into the app) signs
# "cloud" certificates (ClearSpeak Cloud's online signing key) and "org" certificates (one customer's Admin Server).
# A cloud key may sign org certificates. The key at the end of the chain signs tokens.
CERT_PREFIX = "CLNCRT1."
SKEW = 86400  # one day of clock difference allowed, as for tokens
MAX_CHAIN = 2


@dataclass
class Cert:
    kind: str  # cloud | org
    key: str  # base64url, 32-byte Ed25519 public key of the holder
    iat: int
    exp: int
    cid: str = ""
    org: str = ""  # org certificates: the one organisation the holder may license
    orgname: str = ""
    feat: list[str] = field(default_factory=list)  # org: features the holder may put in tokens
    seats: int = 0  # org: seats bought (the Admin Server enforces it; the app cannot count)
    tdays: int = 0  # org: longest token the holder may sign, in days
    v: int = 1

    def to_bytes(self) -> bytes:
        d = {"v": self.v, "kind": self.kind, "key": self.key, "iat": self.iat, "exp": self.exp}
        if self.cid:
            d["cid"] = self.cid
        if self.kind == "org":
            d.update(org=self.org, feat=sorted(self.feat), seats=self.seats, tdays=self.tdays)
            if self.orgname:
                d["orgname"] = self.orgname
        return json.dumps(d, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")

    def public_key(self) -> bytes:
        return b64d(self.key)


def build_cert(cert: Cert, sign) -> str:
    body = cert.to_bytes()
    return f"{CERT_PREFIX}{b64e(body)}.{b64e(sign(body))}"


def parse_cert(text: str, issuer_key: bytes) -> Cert:
    """Checks the signature with `issuer_key` and returns the certificate (raises TokenError("bad certificate"))."""
    try:
        body, sig = _split(text, CERT_PREFIX)
    except TokenError:
        raise TokenError("bad certificate") from None
    _check_sig(issuer_key, sig, body, "bad certificate")
    try:
        d = json.loads(body)
        c = Cert(kind=d["kind"], key=d["key"], iat=int(d["iat"]), exp=int(d["exp"]), cid=d.get("cid", ""), org=d.get("org", ""),
                 orgname=d.get("orgname", ""), feat=list(d.get("feat", [])), seats=int(d.get("seats", 0)), tdays=int(d.get("tdays", 0)),
                 v=d.get("v"))
        if c.v != 1 or c.kind not in ("cloud", "org") or len(c.public_key()) != 32:
            raise ValueError
        if c.kind == "org" and (not c.org or c.tdays <= 0):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise TokenError("bad certificate") from None
    return c


def resolve_chain(chain: list[str], root_key: bytes) -> tuple[bytes, Cert | None, Cert | None]:
    """Walks the chain from the root key. Returns (key that must have signed the token, last certificate, org certificate).
    Each certificate must have been made while its issuer's certificate was valid; root -> cloud -> org, at most 2 long."""
    if len(chain) > MAX_CHAIN:
        raise TokenError("bad certificate")
    issuer, parent, org = root_key, None, None
    for text in chain:
        c = parse_cert(text, issuer)
        if parent is not None:
            if parent.kind != "cloud" or c.kind != "org" or not (parent.iat - SKEW <= c.iat <= parent.exp):
                raise TokenError("bad certificate")
        if c.kind == "org":
            org = c
        issuer, parent = c.public_key(), c
    return issuer, parent, org


def verify_token(token: str, public_key: bytes, current_devices: list[str], now: int) -> Payload:
    """Reference verifier (the app has the Rust twin). `public_key` is the root key. Raises TokenError with the reason."""
    body, sig = _split(token, PREFIX)
    try:
        d = json.loads(body)
        if not isinstance(d, dict):
            raise ValueError
        chain = d.get("oc") or []
        if not isinstance(chain, list) or not all(isinstance(x, str) for x in chain):
            raise ValueError
    except ValueError:
        raise TokenError("bad signature") from None
    signer, last, org = resolve_chain(chain, public_key)
    _check_sig(signer, sig, body, "bad signature")
    if d.get("v") != 1:
        raise TokenError("unsupported version")
    p = Payload(lid=d["lid"], org=d["org"], uid=d["uid"], name=d["name"], dev=d["dev"], feat=d["feat"], iat=d["iat"], exp=d["exp"], min=d["min"],
                email=d.get("email", ""), orgname=d.get("orgname", ""), lend=d.get("lend", 0), oc=list(chain))
    if last is not None and not (last.iat - SKEW <= p.iat <= last.exp):
        raise TokenError("bad certificate")
    if org is not None and (p.org != org.org or not set(p.feat) <= set(org.feat) or p.exp - p.iat > org.tdays * 86400):
        raise TokenError("not allowed by certificate")
    if now < p.iat - SKEW:
        raise TokenError("not yet valid")
    if now >= p.exp:
        raise TokenError("expired")
    if not match_devices(p.dev, current_devices, p.min):
        raise TokenError("wrong device")
    return p

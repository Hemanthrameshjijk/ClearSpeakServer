"""Production entry point: `uvicorn licsrv.wsgi:app`. LICSRV_MODE picks what this server is:

* cloud  - ClearSpeak Cloud (Super Admin). Signs with the root key (LICSRV_SIGNING_KEY_FILE), or with an online key under
           a certificate from the root key (LICSRV_CHAIN_FILE, made by scripts/make_cloud_key.py) so the root can stay offline.
* onprem - a customer's Admin Server. Makes its own key on first start (LICSRV_SERVER_KEY_FILE) and signs agents'
           licenses under the certificate ClearSpeak Cloud gives it. It never holds a ClearSpeak key.
"""

from . import keys, tokens
from .config import settings
from .main import create_app

if not settings.key_passphrase:
    raise RuntimeError("LICSRV_KEY_PASSPHRASE is not set")

if settings.mode == "cloud" and settings.payment_provider == "mock" and settings.cookie_secure:
    raise RuntimeError(
        "LICSRV_PAYMENT_PROVIDER is 'mock' (fake payments) on a production setup (LICSRV_COOKIE_SECURE is on). "
        "Set LICSRV_PAYMENT_PROVIDER=razorpay with the Razorpay keys. Mock payments are only for local testing."
    )
if not settings.expected_public_key:
    raise RuntimeError("LICSRV_EXPECTED_PUBLIC_KEY (the root public key built into the ClearSpeak app) is not set")
_root = bytes.fromhex(settings.expected_public_key.strip())

# Tables come from `alembic upgrade head` (run before start; the Dockerfile does it), not from create_all.
if settings.mode == "onprem":
    from .db import SessionLocal
    from .onprem import link

    _key = link.load_server_key(settings.server_key_file, settings.key_passphrase)
    with SessionLocal() as _db:
        _signer = link.make_signer(_db, _key)
    print(f"ClearSpeak Admin Server: server key {_key.public_key().hex()}, link status {_signer.status}", flush=True)
    app = create_app(_signer, create_tables=False, mode="onprem")
    link.start_thread(SessionLocal, _signer)
else:
    _keys = keys.load_encrypted_key(settings.signing_key_file, settings.key_passphrase)
    _pub = _keys.public_key()
    _chain: list[str] = []
    if settings.chain_file:
        _chain = [ln.strip() for ln in settings.chain_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        try:
            _leaf, _, _ = tokens.resolve_chain(_chain, _root)
        except tokens.TokenError:
            raise RuntimeError(f"{settings.chain_file} does not lead from the root key {_root.hex()}.") from None
        if len(_chain) != 1 or _leaf != _pub:
            raise RuntimeError(f"{settings.chain_file} is not the certificate of the signing key {settings.signing_key_file} ({_pub.hex()}).")
        _keys = keys.Chained(_keys, _chain)
    elif _pub != _root:
        raise RuntimeError(
            f"The signing key {settings.signing_key_file} (public key {_pub.hex()}) is not the key the ClearSpeak app trusts "
            f"({_root.hex()}) and no LICSRV_CHAIN_FILE certifies it. Licenses from it would be rejected."
        )
    print(f"ClearSpeak Cloud: signing with public key {_pub.hex()}" + (" under a certificate from the root key" if _chain else " (root key)"), flush=True)
    app = create_app(_keys, create_tables=False, mode="cloud")

# Agent API v2: delete logs, events and recordings past their retention, once an hour (both modes).
from .agent2 import worker as _agent2_worker  # noqa: E402
from .db import SessionLocal as _SessionLocal  # noqa: E402

_agent2_worker.start(_SessionLocal)

# Speech-to-text on this server for calls whose transcript is missing or partial (only when its model is installed).
from .agent2 import asr as _asr  # noqa: E402

_asr.start_sweeper(_SessionLocal)

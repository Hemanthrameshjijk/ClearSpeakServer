# ClearNAI license server

Admins create users and issue device-bound license tokens that the ClearNAI app checks offline (see
`docs/token-spec.md`). Python 3.11+, FastAPI, SQLAlchemy, PostgreSQL (SQLite for dev/tests).

## First setup

    python -m venv .venv && .venv/Scripts/pip install -r requirements.txt
    python scripts/newkey.py signing.key          # production signing key (encrypted); prints the public key for the app
    # .env (never commit): LICSRV_SESSION_SECRET (32+ random chars), LICSRV_KEY_PASSPHRASE, LICSRV_DATABASE_URL
    alembic upgrade head                              # create the tables
    python scripts/create_admin.py you@example.com    # super admin; signs in with email + password
    uvicorn licsrv.wsgi:app --port 8000

Put a TLS reverse proxy in front (see `docker-compose.yml`). The public key from `newkey.py` goes into the app's
`app/src/license_key.rs`; rebuild the app after that. **Back up `signing.key` and its passphrase offline: without them no
new valid token can be made. If someone else gets them they can make tokens for anyone.**

## Tests

    python -m pytest -q

`tests/vectors.json` is shared with the app repo (regenerate with `scripts/make_vectors.py` only when the format changes).

## Two modes: ClearSpeak Cloud and the on-prem Admin Server

The same code runs as either, chosen by `LICSRV_MODE`:

* `cloud` (default): **ClearSpeak Cloud**, the Super Admin console. ClearSpeak staff create organisations, plans and
  editions; Enterprise Cloud customers' admins use it as their admin panel. For **On-Prem** organisations it makes Admin
  Server activation codes, gives each Admin Server a certificate at its daily check-in, and shows every server's
  version, seats used and last check-in (`licsrv/cloud/`).
* `onprem`: a customer's **Admin Server**, one organisation. The first start shows `/setup` (owner sign-in + activation
  code). It makes its own key, signs its agents' licenses under the certificate from the Cloud and checks in daily
  (`licsrv/onprem/`). Install bundle: `deploy/onprem/`; its image leaves the Cloud code out.

Shared by both: `licsrv/*.py` (people, licenses, devices, the agent API, the portal pages). The licence chain is in
`docs/token-spec.md`; `scripts/make_cloud_key.py` makes the Cloud's online key so the root key can stay offline.
`LICSRV_EXPECTED_PUBLIC_KEY` (the root public key in the app) is required in both modes.

## What is not built yet

The rest of the on-prem plan: teams and roles (Supervisor, Auditor), signed policies, enrol tokens, the live agent
WebSocket, event/log/recording uploads, reports, release rings, SSO/AD, the Windows Server installer and the agent MSI.
Tables come from migrations: `alembic upgrade head` before starting (the Dockerfile does this).

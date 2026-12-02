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

Settings are `LICSRV_*` environment variables or lines in `.env` in the folder the server starts in (all of them are in
`licsrv/config.py`; they are read once at start, so restart the server after a change). Ones worth knowing:

* `LICSRV_MODE`: `cloud` or `onprem` (above).
* `LICSRV_UNLIMITED_SEATS` (default `false`): **on-prem Admin Server only.** `true` lets the server issue licenses with no
  seat limit: neither the organisation's seats nor the seat count in the certificate from the Cloud stops activation,
  enrolment or issuing by hand. Seats used are still counted, shown and reported at check-in; the pages show the limit
  as "Unlimited". Ignored in `cloud` mode. On the Windows install, add `LICSRV_UNLIMITED_SEATS=true` to
  `C:\ClearSpeakAdmin\.env` and restart the scheduled task "ClearSpeak Admin Server".

Shared by both: `licsrv/*.py` (people, licenses, devices, the agent API, the portal pages). The licence chain is in
`docs/token-spec.md`; `scripts/make_cloud_key.py` makes the Cloud's online key so the root key can stay offline.
`LICSRV_EXPECTED_PUBLIC_KEY` (the root public key in the app) is required in both modes.

## Agent API v2 and the Admin Panel

`licsrv/agent2/` (contract: `docs/agent-api-v2.md`) adds, without changing any v1 table or route: enrolment by installer
setting (no per-agent code), teams, Supervisor and Auditor roles, signed policies, events, app logs, live agents and
commands, live listen, recordings with transcripts and rights, reports, release rings and an hourly retention clean-up.
Pages: Live agents, Teams and roles, Policies, Downloads, Logs, Reports, Recordings, Updates.
Tools: `scripts/clearspeak_admin.py` (status, backup, reset-owner, support-bundle, cleanup).
Installers: `deploy/onprem/` (Linux, Docker) and `deploy/onprem-windows/` (Windows Server, scheduled task; `scripts/make_windows_release.py` builds the offline zip).

## What is not built yet

Owner 2FA and AD/LDAP/SSO sign-in, a Settings page (SMTP, retention per org), the agent MSI, Opus compression and
per-recording encryption on the PC (recordings travel as WAV over HTTPS and are kept on the server's disk).
Tables come from migrations: `alembic upgrade head` before starting (the Dockerfile and install.ps1 do this).

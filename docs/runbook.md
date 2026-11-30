# Runbook

## Roles and the company flow
1. **ClearNAI staff (super admin)** open **Organisations**, create the company and its owner (name, email, seats, free days, features) and hand over the temporary password shown once.
2. **The owner** signs in, chooses a password, adds admins on **Team**, people on **People**, and pays on **Billing**.
3. **Admins** add people and issue licenses. Seats = licenses active at once; revoking or switching a person off frees the seat.
4. A license can never run longer than the paid period. When the period ends, new licenses are blocked until the owner renews.

## Payments
Set `LICSRV_PAYMENT_PROVIDER=razorpay`, `LICSRV_RAZORPAY_KEY_ID`, `LICSRV_RAZORPAY_KEY_SECRET`, `LICSRV_RAZORPAY_WEBHOOK_SECRET`, `LICSRV_SEAT_PRICE_PAISE`.
In the Razorpay dashboard add a webhook to `https://YOUR-DOMAIN/v1/webhooks/razorpay` for `payment.captured` and `order.paid`. `mock` is for local testing only.

## Everyday: issue a license
1. The user opens ClearNAI > Profile, presses **Copy** next to "This PC's Device Code", and sends it to you.
2. Sign in to the portal > **Issue license**: choose the user, paste the code, tick the features, choose the days.
3. Send the text (or the `.lic` file) back. The user pastes it, or uses **Import .lic file**, on the Profile page.
4. Renew before it expires from the dashboard ("Expiring in the next 30 days"). A new token replaces the old one.

## A user changes PC or reinstalls Windows
Ask for the new Device Code, then on **Licenses** use the replace-device action (API: `POST /v1/licenses/{id}/replace-device`).
The old license is marked replaced. A reinstall that keeps the BIOS and disk usually still works (2 of 3 parts match).

## Someone leaves
Users > **Switch off**. Their active licenses are revoked. Offline copies keep working until their expiry date, so keep
expiry short (30 to 90 days) for people who may leave.

## The signing key
`signing.key` is encrypted with a passphrase. Without both, no new valid license can be made; with both, anyone can make
licenses for anyone. Keep an offline backup of the file and the passphrase in different places. If it is ever lost or
leaked: make a new key (`scripts/newkey.py`), put its public key into the app (`app/src/license_key.rs`), release a new
app version, and reissue every license.

## Moving from this PC to a real host
* Put the server on a machine with a TLS reverse proxy in front (see `docker-compose.yml`); never expose port 8000.
* Use PostgreSQL (`LICSRV_DATABASE_URL=postgresql+psycopg://...`), run `alembic upgrade head`, keep `LICSRV_COOKIE_SECURE=true`.
* Set `LICSRV_SESSION_SECRET` and `LICSRV_KEY_PASSPHRASE` as secrets on the host, not in files next to the code.
* Back up the database and the key; test restoring them.

## On-Prem customers (Admin Servers)
1. **Organisations** > the customer > **Edition and Admin Servers**: set *Enterprise On-Prem*, the longest license (days)
   and how many days the server may work without reaching the Cloud (default 30). Set seats, features and *valid for* on
   the Plan card as for any customer.
2. **Make Admin Server activation code** (valid 72 hours, once). Send it with `deploy/onprem/` to the customer's IT.
3. They run `./install.sh <hostname>` and open `https://<hostname>/setup`: owner sign-in + the code. The server then
   shows in the list with its version, seats used, PCs online and certificate end.
4. Every day it checks in and gets a new certificate with the current plan. If it cannot reach the Cloud it keeps working
   until the certificate ends; then it stops making new licenses (agents keep the ones they have).
5. Air-gapped site: they download a renewal request on **Plan and licence**; paste it under **Offline renewal** on the
   customer's page here; send the answer back for them to import.
6. **Switch off** stops a server's renewals. Licenses it already made run to their own end.

The agent app must be a version that checks certificate chains (`oc`) before any customer uses an Admin Server.

## Taking the root key offline
Once every PC runs an app that checks certificate chains:
1. On an offline PC with `signing.key`: `python scripts/make_cloud_key.py signing.key cloud.key cloud.chain 730`.
2. Copy `cloud.key` and `cloud.chain` to the Cloud server. Set `LICSRV_SIGNING_KEY_FILE` to `cloud.key`,
   `LICSRV_KEY_PASSPHRASE` to its passphrase and `LICSRV_CHAIN_FILE` to `cloud.chain`. Keep `LICSRV_EXPECTED_PUBLIC_KEY`
   as the root key. Restart; the log says "under a certificate from the root key".
3. Remove `signing.key` from the server and keep it with its passphrase offline in two places. Make the next cloud key
   before `cloud.chain` ends (the script prints the date).

## Privacy
The server stores names, emails, employee ids and hashes of hardware values (never raw serial numbers). Decide how long
to keep revoked or expired records, tell users what is stored, and limit who can open the portal and the audit log.

# ClearNAI token v1 and Device Code

This file is the contract between this server (Python, `licsrv/tokens.py`) and the app (Rust, `crates/license`).
`tests/vectors.json` holds fixed tokens signed with a test-only key; both sides check their verifier against it.

## Device Code (what the app shows, what the admin pastes)

Hardware values read on the PC: `guid` (Windows MachineGuid), `bios` (BIOS/board serial), `cpu` (processor id),
optional `disk` (system disk serial). Each is lower-cased and trimmed; placeholder values ("To be filled by O.E.M.",
"Default string", empty, ...) become `unknown`. Then:

    h(name, value) = first 5 bytes of SHA-256("clearnai-device-v1|" + name + "|" + value)
    component text = base32 (RFC 4648, no padding) of h  -> 8 characters

The Device Code is the component texts joined in the order guid, bios, cpu[, disk] (24 or 32 characters), shown in
groups of four separated by dashes. Parsing ignores dashes, spaces and case. Raw serial numbers are never sent or stored.
A code whose `guid` part is the `unknown` hash is refused.

## Token

    CLNAI1.<base64url(payload)>.<base64url(signature)>        (no padding)

`payload` is compact UTF-8 JSON with sorted keys; the signature is Ed25519 over exactly those bytes. The verifier
checks the signature over the received bytes first, and only then parses.

| key | meaning |
|---|---|
| `v` | format version, 1 |
| `lid` | license id (uuid) |
| `org`, `uid` | organisation and user ids |
| `name` | the user's name, shown in the app |
| `dev` | component texts (3 or 4, same order as the Device Code) |
| `min` | how many components must match (2) |
| `feat` | features switched on: `nc`, `bvc`, `accent` |
| `iat`, `exp` | issued and expiry, unix seconds |

## Verification (both implementations)

1. Prefix and shape. 2. Signature with the public key built into the app. 3. `v == 1`.
4. `now >= iat - 86400` (one day of clock skew allowed), otherwise "not yet valid".
5. `now < exp`, otherwise "expired".
6. Device match: count components equal to the current PC's (an `unknown` component never matches);
   need at least `min` matches and at least one *strong* match (guid, bios or disk; the CPU id alone is not enough
   because identical PC models share it).

## Known limits

* A patched app can skip all of this; code signing and integrity checks raise the effort, they do not remove it.
* Revocation offline only happens at renewal; keep `exp` short (30-90 days).
* The clock guard in the app is a deterrent: a user who rolls the clock back and deletes its marker defeats it.

## Optional fields (added later, still version 1)
* `email`: the person's email address, as entered on the server.
* `orgname`: the organisation's name.

Both are left out when empty. Verifiers must ignore fields they do not know and treat missing optional fields as empty.
* `lend`: when the license itself ends (unix seconds). Only in tokens of **online** licenses (the app activated itself
  with an activation code). Their `exp` is short (the organisation's grace days, default 3) and the app gets a fresh
  token at every check-in; `lend` is the date to show the person. Missing means `exp` is the end of the license.

## Online licenses (activation and check-in)

* `POST /v1/agent/activate` with `{code, device_code, device_pubkey, app_version}`: `device_pubkey` is base64url of a
  32-byte Ed25519 public key the app generated and keeps (private half DPAPI-protected on the PC). Returns
  `{device_id, license_id, token, server_time, checkin_hours, license_end}`.
* `POST /v1/agent/checkin`: body is compact JSON `{device_id, ts, app_version}`, header `X-Signature` is base64url of
  the Ed25519 signature of the exact body bytes with the PC's key. `ts` (unix seconds, the PC's clock) must be newer
  than the previous check-in and within a day of the server's time. Returns `{status, server_time, checkin_hours,
  min_app_version}` plus `token` and `license_end` when `status` is `active`. Other statuses: `revoked`, `moved`
  (license moved to another PC), `suspended`, `expired`: the app should stop renewing and let the current token run out
  (or clear it at once for `revoked`/`moved`). An Admin Server without a valid certificate answers `active` without a
  `token`: the app keeps the token it has.

## Licence chain: certificates (`oc`), still version 1

So that the root key can stay offline and customers can run their own Admin Server, a token may be signed by another
key the root key vouches for. The token then carries `oc`: a list of 1 or 2 certificates, root side first.

    CLNCRT1.<base64url(payload)>.<base64url(signature)>        (no padding; Ed25519 over the exact payload bytes)

| key | meaning |
|---|---|
| `v` | 1 |
| `kind` | `cloud` (ClearSpeak Cloud's online key) or `org` (one customer's Admin Server) |
| `key` | base64url of the holder's 32-byte Ed25519 public key |
| `iat`, `exp` | when the certificate was made, and until when its holder may sign (unix seconds) |
| `cid` | optional id |
| `org` | `org` only: the one organisation id the holder may put in tokens |
| `feat` | `org` only: the features the holder may put in tokens |
| `seats` | `org` only: seats bought (enforced by the Admin Server; the app cannot count) |
| `tdays` | `org` only: longest token the holder may sign, in days |
| `orgname` | optional, `org` only |

Verification with a chain (both implementations), in place of step 2 above:

1. Read `oc` from the payload (not trusted yet). At most 2 certificates.
2. Start with the root key. For each certificate: its signature holds with the current key; `v == 1`; `kind` is `cloud`
   or `org` (`org` needs `org` and `tdays > 0`). A second certificate must be an `org` under a `cloud` one, made while
   that one was valid (`parent.iat - 86400 <= iat <= parent.exp`). The current key becomes the certificate's `key`.
3. The token's signature holds with the last key, otherwise "bad signature".
4. The token was made while the last certificate was valid: `cert.iat - 86400 <= token.iat <= cert.exp`, otherwise
   "bad certificate". A token already made keeps working to its own `exp` after the certificate ends.
5. With an `org` certificate: token `org` equals the certificate's, token `feat` is a subset, and
   `exp - iat <= tdays * 86400`; otherwise "not allowed by certificate".
6. Then version, dates and device as before.

No `oc` means the root key signed the token itself, as before. Apps older than this rule refuse tokens with `oc`
("bad signature"): update every app before an Admin Server or a Cloud online key signs anything.

## Admin Servers and ClearSpeak Cloud

* `POST /v1/server/activate` `{code, server_pubkey, hostname, version}`, with a one-time code the Super Admin made for an
  On-Prem organisation. Returns `{deployment_id, status, chain, cert_exp, entitlement, checkin_hours, server_time}`.
* `POST /v1/server/checkin`: compact JSON `{deployment_id, ts, version, seats_used, users, devices_online, health}`,
  header `X-Signature` (server key). `ts` must grow and be within a day of the Cloud's clock. Same answer as activation;
  a `status` other than `active` (`revoked`, `suspended`, `expired`) comes without `chain`.
* Offline: the Admin Server's request file is `CLNREQ1.<base64url of {"body": <base64url request>, "sig": ...}>`; the
  Cloud portal turns it into `CLNRSP1.<base64url answer>`. A request file may be up to 30 days old and works once.
* The Admin Server accepts only a `chain` that leads from the root key to its own key, for the organisation in the
  entitlement. Its local organisation row uses the Cloud's organisation id, because tokens must carry that id.

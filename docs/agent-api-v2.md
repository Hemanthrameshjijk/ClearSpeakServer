# Agent API v2: ClearSpeak app <-> Admin Server

The contract between the ClearSpeak app (Rust, `app/src/server_link/`) and the Admin Server (`licsrv/agent2/`). It adds
enrolment, policies, events, logs, live status, commands, recordings, transcripts, live listen and updates on top of
the online licenses of `token-spec.md` (`/v1/agent/activate`, `/v1/agent/checkin`, which stay as they are).

Everything here is **additive**: an app that never sees an `agent.json` / server address behaves exactly as before,
and a server without these tables still serves v1.

## Where the app finds its server

In this order: env `CLEARSPEAK_LICENSE_URL`; `%ProgramData%\ClearSpeak\agent.json` (written by the installer from the
Admin Server's Downloads page); the address saved at activation (`online.json`); the build-time default.

    agent.json  {"server_url": "https://clearspeak.company.local", "enroll_token": "CSE1-....", "update_ring": "everyone"}

`enroll_token` is optional. The file is read-only for the app (it never writes ProgramData).

## Signed requests

Every v2 call except `enrol` is signed with the PC's device key (the Ed25519 key from activation, `online.json`).

    X-Device-Id:  <device_id>
    X-Timestamp:  <unix milliseconds, the PC's clock>
    X-Signature:  base64url( Ed25519( METHOD + "\n" + PATH_AND_QUERY + "\n" + X-Timestamp + "\n" + hex(sha256(body)) ) )

`PATH_AND_QUERY` is exactly what is sent, e.g. `/v2/agent/logs?name=clearspeak.log&day=2026-11-30`. An empty body
hashes the empty string. The server refuses (401) a bad signature or an unknown / revoked device, and (409) a timestamp
more than 10 minutes from its clock or a (device, timestamp) pair it has already seen. The app never sends two
requests with the same millisecond (one process-wide counter: `max(now_ms, last + 1)`).

Error bodies are `{"detail": "..."}` as everywhere else.

## 1. Enrolment (no per-agent code)

`POST /v2/agent/enrol` (not signed; the enrol token is the secret)

    {"enroll_token": "CSE1-...", "device_code": "...", "device_pubkey": "<b64url 32 bytes>", "app_version": "1.4.0",
     "hostname": "PC-0042", "windows_user": "ACME\\ravi", "user_name": "Ravi Kumar", "user_email": "",
     "person_name": "Asha Kumar"}

Returns exactly what `/v1/agent/activate` returns (`device_id, license_id, token, server_time, checkin_hours,
license_end`) plus `"policy": "<CLNPOL1...>"`. Seats, plan and the token's limits are checked as for any license. An
enrol token has a name, features, license days, optional team, use limit and end date, and can be revoked.

Which person the PC is for:

* `person_name` given (optional; the name typed in the installer, see below): it decides first. Trimmed, inner spaces
  collapsed, at most 200 characters (422 otherwise). Exactly one person of the organisation with that name (ignoring
  case and spaces) = that person; none = a new person with that name (and `user_email`); several = 409
  `"Several people are called <name>. Ask your admin which one is you, or add your surname."`. The `windows_user` is
  then linked to that person, unless it is already linked to someone.
* `person_name` empty or missing (as before): found by `windows_user` (then email), or created with `user_name` (or the
  Windows user name, or the hostname).

Then, either way: a switched-off person is refused (403), a PC the admin switched off is refused (403), the person's old
license for the same PC is replaced, and the token's team is given to a person without one.

Errors: 400 `"This installer's enrol token is not valid any more. Ask your admin for a new installer."` (unknown,
revoked or ended token; counts as a wrong attempt from that network), 429 after too many wrong attempts from one network,
409 `"This installer has been used on as many PCs as allowed. Ask your admin."`, 402/403/503 when no license can be made.

### Installer checks (not signed, change nothing)

The installer asks these before it installs, so the person sees a problem at once. Both validate the token exactly as
enrol does (same 400 / 429 and the wrong-attempt count) and also answer 409 (the message above) once it is used up.

`POST /v2/agent/enrol/check` `{"enroll_token": "CSE1-..."}` -> `{"ok": true, "org": "<organisation name>", "team":
"<team name or empty>"}`.

`POST /v2/agent/enrol/person` `{"enroll_token": "CSE1-...", "name": "Asha Kumar"}` ->

    {"status": "existing", "name": "<the person's name as stored>", "active": true}
    {"status": "new", "name": "<the typed name, tidied>"}
    {"status": "ambiguous", "name": "<the typed name, tidied>"}

`name` is tidied and matched as `person_name` above; an empty or over-200-character name answers 422
(`"Enter your name."` / `"Enter a name of at most 200 characters."`). Nothing else about anyone is returned (no list of
people). `active: false` means the admin switched that person off: enrolling as them will be refused. For `ambiguous`
the installer asks for a surname or to contact the admin. The app then enrols at its first start with `person_name` =
the name the installer got back.

### Unlimited seats (on-prem Admin Server)

With `LICSRV_UNLIMITED_SEATS=true` on an Admin Server (`LICSRV_MODE=onprem`), no seat limit refuses an enrolment,
activation or license (neither the organisation's seats nor the seat count in the certificate). Everything else is
checked as usual. Ignored on ClearSpeak Cloud. Read at start: restart the server after changing it.

## 2. Policy

A policy is what the admin decided for this PC's person: signed by the same key that signs its license tokens, so a
changed settings file cannot unlock anything.

    CLNPOL1.<base64url(json)>.<base64url(signature)>

    {"v": 1, "org": "<org id>", "uid": "<user id>", "dev": "<device id>", "ver": 17, "iat": 1796000000,
     "features": {"nc": {"mode": "agent", "default": true}, "bvc": {"mode": "on"}, "accent": {"mode": "off"}},
     "settings": {"settings_password": true, "settings_password_hash": "", "can_quit": true, "preshift": "optional",
                  "recording": "never", "transcript_upload": false, "log_upload": true,
                  "outbox_mb": 50, "recording_disk_mb": 2048, "update_ring": "everyone",
                  "show_listen_notice": true, "transcription": "agent", "call_recording": "agent"}}

* `settings_password`: the app's full window needs its admin password (default true, as the app always did).
  `settings_password_hash`: `""` = the app's built-in password, else
  `pbkdf2-sha256$100000$<salt>$<hash>` (base64url without padding; 16-byte salt, PBKDF2-HMAC-SHA256, 100000 rounds,
  32-byte hash of the UTF-8 password). The server never shows it.
* `transcription` (live transcript on the PC) and `call_recording` (the PC records calls at all): `on` = forced on and
  locked, `off` = forced off and locked, `agent` = the agent's own switch. `recording` only decides whether recordings
  are sent to this server (`never`, `always`, `agent` = when the agent records).
* `mode`: `off` (feature hidden and off), `on` (on and locked), `agent` (the agent's own switch; `default` for a new PC).
  A feature not in the license token is off whatever the policy says.
* The app verifies the signature with the key that signed its current license token (the last key of the token's `oc`
  chain, or the root key when there is no chain), checks `org`, `uid`, `dev` against its token / device, and keeps the
  policy with the highest `ver`. No valid policy = today's behaviour (every licensed feature is the agent's choice).

`POST /v2/agent/policy` (signed, body `{}`) -> `{"policy": "CLNPOL1..."}`. Heartbeat answers carry `policy_ver`; the app
fetches again when it is higher than what it has.

## 3. Events (store and forward)

The app writes events to a local outbox first and uploads them in batches (every 60 s, or at 50 events).

`POST /v2/agent/events` (signed)

    {"events": [{"id": "<uuid made on the PC>", "seq": 1842, "type": "call.summary", "ts": 1796000000123,
                 "body": {...}}, ...]}            (at most 200 events, 1 MB)

-> `{"acked": ["<id>", ...]}`. An id already stored is acked again (idempotent). `seq` grows by one per event per device;
the server shows gaps. Types and their `body` (all fields optional; unknown fields are kept):

| type | body |
|---|---|
| `call.summary` | `call_id, start, end, duration_s, apps[], features_pct{nc,bvc,accent}, switches[], accent_voice, mic` |
| `call.quality` | `call_id, latency_p50_ms, latency_p95_ms, latency_p99_ms, dropouts, clipping_pct, speech_db, noise_db, accent_rtf` |
| `preshift` | `verdict, speech_db, noise_db, clipping_pct, bt_dropouts, accent_ready` |
| `exposure` | `dose_pct, listen_minutes, shocks_blocked` |
| `perf` | `cpu_pct, ram_mb, lowend_step, watchdog_resets` |
| `error` | `kind, message` (engine start/stop, crash cause, driver or mic missing, clock guard, ...) |
| `status` | `from, to, reason` |
| `inventory` | `hostname, windows_user, domain, os, cpu, ram_mb, app_version, audio_devices[], timezone` |

Never in events: caller names or numbers, window titles, keystrokes, the license token.

## 4. Logs

`POST /v2/agent/logs?name=<file name>&day=<YYYY-MM-DD>` (signed, body = the log file gzip-compressed,
`Content-Type: application/gzip`, at most 20 MB) -> `{"stored": true}`. Uploading the same name and day again
replaces it. Sent once a day for the previous day's log, and at once for a `collect_logs` command. Without an Admin
Server the app keeps copying logs to its configured shares as before.

## 5. Heartbeat, live status and commands

`POST /v2/agent/heartbeat` (signed, every `next_s` seconds while running: the last answer's value, 10 by default)

    {"state": "ok|in_call|idle|error", "in_call": true, "call_app": "Teams", "features": {"nc": true, "bvc": false,
     "accent": true}, "accent_voice": "male 2", "policy_ver": 17, "outbox": 3, "app_version": "1.4.0",
     "license_exp": 1796000000, "route": "lan"}

-> `{"server_time": ..., "policy_ver": 18, "commands": [{"id": "...", "type": "message", "args": {"text": "..."}}],
"update": {"version": "1.5.0", "sha256": "...", "size": 123, "notes": "..."} | null, "access": {"ok": true, "reason": ""},
"next_s": 10}`

`next_s` = env `LICSRV_HEARTBEAT_S` on the server (default 10, kept within 5..300), so a saved policy or a command
reaches a running PC within about 15 seconds.

A PC is *online* while heartbeats arrive (shown offline after 90 s without one).

Commands (the app runs each once, by id) and their result:

| type | args | the app does |
|---|---|---|
| `message` | `text` | shows it |
| `refresh_policy` | | fetches the policy now |
| `collect_logs` | | uploads today's and yesterday's log now |
| `sign_out` | | forgets its license (as Sign out) |
| `listen.start` | `session` | starts live listen (section 8) |
| `listen.stop` | `session` | stops it |

`POST /v2/agent/command-result` (signed) `{"id": "...", "ok": true, "detail": ""}` -> `{}`.

## 6. Recordings

`POST /v2/agent/recordings?call_id=<id>&part=<n>&parts=<total>&sha256=<hex of the whole file>&format=wav&start=<unix ms>&duration_s=<n>`
(signed, body = part `n` (0-based) of the file, each part at most 8 MB, `Content-Type: application/octet-stream`)
-> `{"received": [0, 1, ...], "complete": false}` and, after the last part when the whole file's sha256 matches,
`{"complete": true}`. Parts already received are accepted again (resumable). The app deletes its copy after
`complete` unless its policy keeps it. Only uploaded when the policy's `recording` is not `never`.

## 7. Transcripts

`POST /v2/agent/transcripts` (signed) `{"call_id": "...", "lang": "en", "segments": [{"speaker": "agent|caller",
"start_ms": 0, "end_ms": 2300, "text": "...", "conf": 0.91}]}` -> `{"stored": true}`. Card numbers, phone numbers,
emails and 12-digit ids are masked on the PC before upload (the server masks again). Refused (403) when the policy's
`transcript_upload` is false, as recordings are when `recording` is `never`.

## 8. Live listen

A supervisor presses Listen: the server queues `listen.start {session}`; the app then sends the call audio as it
happens:

`POST /v2/agent/listen/<session>?seq=<n>` (signed, body = 16 kHz 16-bit little-endian PCM, stereo interleaved
(left agent, right caller), about 0.5 s per request) -> `{"continue": true}` or `{"continue": false}` (stop sending).

Nothing is written to disk on either side. The browser fetches the audio from the server and plays it ~1 s behind.
The app shows "Supervisor listening" while sending, when the policy's `show_listen_notice` is on (default).

## 9. Updates

Admins upload a release (installer file, version, notes) and pick the ring. The heartbeat answer's `update` names the
newest release for the PC's ring that is newer than its version. `GET /v2/agent/update/<version>` (signed, empty body)
returns the installer; the app checks the size and sha256, then offers "Update now" (it never installs silently).

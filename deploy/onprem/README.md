# ClearSpeak Admin Server: install

For the customer's IT team. About one hour.

**You need:** a Linux VM with Docker (2 vCPU, 4 GB RAM, 50 GB disk for up to 200 agents), a DNS name agents can reach
on your network (for example `clearspeak.company.local`), outbound HTTPS from the VM to ClearSpeak Cloud, and the
activation code ClearSpeak sent you. Nothing needs to come in from the internet.

1. Copy this folder to the VM and run `sudo ./install.sh clearspeak.company.local`. It writes `.env` with random
   secrets. **Back up `.env`**: without it the server's key cannot be opened.
2. HTTPS certificate (`CADDY_TLS` in `.env`): `internal` (the default; push Caddy's root certificate to agent PCs by
   GPO), your own (`/certs/server.crt /certs/server.key`, with both files in `./certs`), or an email address for
   Let's Encrypt when the name is public. After changing it: `docker compose up -d`.
3. Open `https://clearspeak.company.local/setup`, create the owner sign-in and type the activation code.
4. Add people, then **Activate an agent** to make a one-time code for each PC; the agent types it into ClearSpeak once.
   Use an agent installer whose license server is `https://clearspeak.company.local` (ClearSpeak builds it for you).

**Every day** the server checks in with ClearSpeak Cloud. It sends seat counts and health only, and gets its renewed
certificate. Without the Cloud it keeps working for the days in your plan (usually 30); **Plan and licence** shows the
date and lets you renew by file if this server has no internet at all.

**Backups:** schedule `docker compose exec db pg_dump -U licsrv licsrv > backup.sql`, and keep a copy of `.env`.

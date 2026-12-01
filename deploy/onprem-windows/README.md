# ClearSpeak Admin Server on Windows Server

For customers whose servers run Windows (2019, 2022, 2025). About 30 minutes. For Linux with Docker see `../onprem/`.

**You need:** a Windows Server joined to your network (2 vCPU, 4 GB RAM, 50 GB disk for up to 200 agents), a DNS name
agents can reach (for example `clearspeak.company.local`), outbound HTTPS to ClearSpeak Cloud, internet for the first
install unless you use the release zip (it carries Python and every package), and the activation code ClearSpeak sent you.

1. Copy the release zip to the server and unzip it (for example to C:\ClearSpeak-server). Open **PowerShell as Administrator** in `deploy\onprem-windows`:

       powershell -ExecutionPolicy Bypass -File install.ps1 -Hostname clearspeak.company.local

   Options: `-Port 8443`, `-CertFile` / `-KeyFile` (your company certificate, PEM), `-DatabaseUrl postgresql+psycopg://...`
   (default: SQLite in `C:\ClearSpeakAdmin-data`), `-InstallDir`, `-DataDir`.
2. **Back up `C:\ClearSpeakAdmin\.env`** somewhere safe; it holds the passphrase of the server key.
3. With the self-signed certificate, push `C:\ClearSpeakAdmin-data\tls-cert.pem` to agent PCs' *Trusted Root
   Certification Authorities* by Group Policy.
4. Open `https://clearspeak.company.local/setup`, create the owner sign-in and type the activation code.
5. **Downloads** makes the installer setting for agents' PCs (silent install line for GPO / Intune / SCCM).

Upgrading: copy the new server folder and run `install.ps1` again; it keeps settings, data and keys.
Looking after it: `cd C:\ClearSpeakAdmin` then `.venv\Scripts\python scripts\clearspeak_admin.py status | backup <folder> |
reset-owner <email> | support-bundle <file>`. Schedule `backup` daily in Task Scheduler, and back up
`C:\ClearSpeakAdmin-data\files` (recordings and logs).

The server runs as the scheduled task **ClearSpeak Admin Server** (at boot, as SYSTEM); `run_server.py` restarts it
if it stops. Stop / start: `Stop-ScheduledTask "ClearSpeak Admin Server"` / `Start-ScheduledTask "ClearSpeak Admin Server"`.
Log: `C:\ClearSpeakAdmin-data\server.log`.

"""clearspeak-admin: looking after an Admin Server from its own console.

    python scripts/clearspeak_admin.py status                 what this server is, its link to ClearSpeak, counts
    python scripts/clearspeak_admin.py backup <folder>        SQLite: copies the database; PostgreSQL: prints the pg_dump line
    python scripts/clearspeak_admin.py reset-owner <email>    new temporary password for a sign-in (prints it once)
    python scripts/clearspeak_admin.py support-bundle <file>  a zip for ClearSpeak support: versions, link state, counts and
                                                              the last 200 audit actions (no names, emails, tokens or keys)
    python scripts/clearspeak_admin.py cleanup                runs the retention clean-up now
    python scripts/clearspeak_admin.py asr-model [name]       downloads the speech-to-text model (default small.en, about
                                                              480 MB) so the server transcribes calls whose transcript is
                                                              missing or partial; then nothing else is needed

Run it in the server's folder with the same settings (.env) the service uses."""

import json
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import func, select  # noqa: E402

from licsrv import service  # noqa: E402
from licsrv.config import settings  # noqa: E402
from licsrv.db import SessionLocal  # noqa: E402
from licsrv.models import AdminUser, AuditLog, CloudLink, Device, License, Org, User  # noqa: E402


def counts(db) -> dict:
    c = lambda m, *w: db.scalar(select(func.count()).select_from(m).where(*w)) or 0  # noqa: E731
    from licsrv.agent2.models import AgentEvent, AgentFile

    return {"organisations": c(Org), "people": c(User), "sign_ins": c(AdminUser), "active_licenses": c(License, License.status == "active"),
            "active_pcs": c(Device, Device.status == "active"), "events": c(AgentEvent), "recordings": c(AgentFile, AgentFile.kind == "recording"),
            "log_files": c(AgentFile, AgentFile.kind == "log")}


def status() -> dict:
    with SessionLocal() as db:
        link = db.get(CloudLink, 1)
        out = {"mode": settings.mode, "database": settings.database_url.split(":", 1)[0], "public_url": settings.public_url,
               "data_dir": str(Path(settings.data_dir).resolve()), "counts": counts(db)}
        if link:
            out["cloud_link"] = {"status": link.status, "cloud_url": link.cloud_url, "deployment_id": link.deployment_id,
                                 "certificate_until": link.cert_exp.isoformat() if link.cert_exp else None,
                                 "last_checkin": link.last_checkin_at.isoformat() if link.last_checkin_at else None, "last_error": link.last_error}
        return out


def main() -> None:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(2)
    cmd = args[0]
    if cmd == "status":
        print(json.dumps(status(), indent=2))
    elif cmd == "backup" and len(args) == 2:
        dest = Path(args[1])
        dest.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        url = settings.database_url
        if url.startswith("sqlite:///"):
            src = Path(url[len("sqlite:///"):])
            import sqlite3

            target = dest / f"licsrv-{stamp}.db"
            with sqlite3.connect(src) as a, sqlite3.connect(target) as b:
                a.backup(b)  # consistent copy while the service runs
            print(f"Database copied to {target}")
        else:
            print("PostgreSQL: run  pg_dump --format=custom --file <folder>/licsrv-" + stamp + ".dump <database>  (Task Scheduler / cron)")
        for name in ("server.key", ".env"):
            p = Path(settings.server_key_file) if name == "server.key" else Path(".env")
            if p.exists():
                shutil.copy2(p, dest / f"{p.name}-{stamp}")
                print(f"{p.name} copied (keep the backup folder private: with .env it can open the server key)")
        files = Path(settings.data_dir)
        if files.exists():
            print(f"Also back up the uploaded files folder: {files.resolve()}")
    elif cmd == "reset-owner" and len(args) == 2:
        with SessionLocal() as db:
            a = db.scalar(select(AdminUser).where(AdminUser.email == args[1].strip().lower()))
            if not a:
                sys.exit("No sign-in with that email.")
            print(f"Temporary password for {a.email} (change it at the first sign-in): {service.reset_password(db, a)}")
    elif cmd == "support-bundle" and len(args) == 2:
        with SessionLocal() as db:
            audit = [{"ts": r.ts.isoformat(), "action": r.action, "target_type": r.target_type}
                     for r in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200))]
        with zipfile.ZipFile(args[1], "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("status.json", json.dumps(status(), indent=2))
            z.writestr("audit.json", json.dumps(audit, indent=2))
            z.writestr("python.txt", sys.version)
        print(f"Support bundle written to {args[1]}. Look inside before sending it.")
    elif cmd == "cleanup":
        from licsrv.agent2 import worker

        with SessionLocal() as db:
            print(json.dumps(worker.sweep(db), indent=2))
    elif cmd == "asr-model" and len(args) <= 2:
        from licsrv.agent2 import asr

        name = args[1] if len(args) == 2 else "small.en"
        try:
            from huggingface_hub import snapshot_download
        except ImportError:
            print("The speech-to-text package is not installed: .venv\\Scripts\\python -m pip install -r requirements-asr.txt")
            sys.exit(1)
        dest = asr.model_dir()
        dest.mkdir(parents=True, exist_ok=True)
        print(f"Downloading Systran/faster-whisper-{name} to {dest} ...")
        snapshot_download(f"Systran/faster-whisper-{name}", local_dir=str(dest))
        print(f"Done. {asr.why_not() or 'This server now transcribes calls whose transcript is missing or partial.'}")
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()

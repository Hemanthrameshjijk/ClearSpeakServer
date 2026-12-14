"""Builds the Windows Server release zip of the Admin Server: what install.ps1 needs and nothing else (no ClearSpeak
Cloud code, tests, keys or .env), plus an offline bundle so the server needs no internet to install.

    python scripts/make_windows_release.py <bundle folder> <out.zip>

<bundle folder> holds python-3.12.8-amd64.exe and wheels\\ (from
`pip download -r requirements.txt --only-binary=:all: --platform win_amd64 --python-version 3.12 -d wheels`).
Files come from the git HEAD, so commit first."""

import io
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEEP = ("licsrv/", "migrations/", "alembic.ini", "requirements.txt", "requirements-asr.txt", "scripts/clearspeak_admin.py", "deploy/onprem-windows/", "README.md")
DROP = ("licsrv/cloud/",)


def main() -> None:
    bundle, out = Path(sys.argv[1]), Path(sys.argv[2])
    names = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
    files = [n for n in names if n.startswith(KEEP) and not n.startswith(DROP)]
    py = bundle / "python-3.12.8-amd64.exe"
    wheels = sorted((bundle / "wheels").glob("*.whl"))
    if not py.is_file() or not wheels:
        sys.exit(f"{bundle} needs python-3.12.8-amd64.exe and wheels\\*.whl")
    top = "ClearSpeak-AdminServer/"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n in files:
            data = subprocess.run(["git", "show", f"HEAD:{n}"], cwd=ROOT, capture_output=True, check=True).stdout
            z.writestr(top + n, data)
        z.write(py, top + "deploy/onprem-windows/bundle/" + py.name)
        for w in wheels:
            z.write(w, top + "deploy/onprem-windows/bundle/wheels/" + w.name)
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    print(f"{out}: {len(files)} files from {head}, Python installer, {len(wheels)} wheels, {out.stat().st_size / 1e6:.0f} MB")


if __name__ == "__main__":
    main()

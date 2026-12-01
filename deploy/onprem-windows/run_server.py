"""Keeps the ClearSpeak Admin Server running on Windows (started at boot by the scheduled task install.ps1 creates).

    python run_server.py <port> <cert.pem> <key.pem> <logfile>

Runs uvicorn as a child process, writes its output to <logfile> (rotated at 10 MB, 5 kept) and starts it again 10
seconds after it stops. Run from the install folder (it reads .env there)."""

import logging
import logging.handlers
import subprocess
import sys
import time


def main() -> None:
    port, cert, key, logfile = sys.argv[1:5]
    log = logging.getLogger("server")
    handler = logging.handlers.RotatingFileHandler(logfile, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    cmd = [sys.executable, "-m", "uvicorn", "licsrv.wsgi:app", "--host", "0.0.0.0", "--port", port, "--ssl-certfile", cert,
           "--ssl-keyfile", key, "--proxy-headers"]
    while True:
        log.info(f"{time.strftime('%Y-%m-%d %H:%M:%S')} starting the Admin Server on port {port}")
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        for line in proc.stdout:
            log.info(line.rstrip())
        code = proc.wait()
        log.info(f"{time.strftime('%Y-%m-%d %H:%M:%S')} the Admin Server stopped (exit {code}); starting again in 10 s")
        time.sleep(10)


if __name__ == "__main__":
    main()

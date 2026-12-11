"""Keeps the ClearSpeak Admin Server running on Windows (started at boot by the scheduled task install.ps1 creates).

    python run_server.py <port> <cert.pem> <key.pem> <logfile>

Runs uvicorn as a child process, writes its output to <logfile> (rotated at 10 MB, 5 kept) and starts it again 10
seconds after it stops. Run from the install folder (it reads .env there).

Two guards against a server that runs but no longer answers (11 Dec 2026: the log said "Accept failed on a socket ...
WinError 64 The specified network name is no longer available" and port 443 stopped listening while the process
stayed up, so nothing restarted it):
- uvicorn uses asyncio's selector loop. On Windows the default proactor loop closes the listening socket for good when
  one incoming connection fails that way (CPython's `_start_serving`), and never accepts again.
- A watchdog connects to the port every 30 s; when it cannot connect 3 times in a row, it stops the server so the loop
  below starts it again."""

import logging
import os
import logging.handlers
import socket
import subprocess
import sys
import threading
import time

CHECK_EVERY_S = 30
FAILS_BEFORE_RESTART = 3
STARTUP_GRACE_S = 60


def answers(port: int) -> bool:
    """Something accepts a TCP connection on this PC's port (the TLS handshake is not needed to know it listens)."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            return True
    except OSError:
        return False


def watch(proc: subprocess.Popen, port: int, log: logging.Logger) -> None:
    """Stops `proc` once the port has not answered `FAILS_BEFORE_RESTART` checks in a row (after a start-up grace)."""
    time.sleep(STARTUP_GRACE_S)
    fails = 0
    while proc.poll() is None:
        fails = 0 if answers(port) else fails + 1
        if fails >= FAILS_BEFORE_RESTART:
            log.info(f"{time.strftime('%Y-%m-%d %H:%M:%S')} watchdog: port {port} has not answered for "
                     f"{fails * CHECK_EVERY_S} s although the server runs; restarting it")
            kill_tree(proc)
            return
        time.sleep(CHECK_EVERY_S)


def command(port: str, cert: str, key: str) -> list[str]:
    return [sys.executable, "-m", "uvicorn", "licsrv.wsgi:app", "--host", "0.0.0.0", "--port", port, "--ssl-certfile", cert,
            "--ssl-keyfile", key, "--proxy-headers", "--loop", "asyncio:SelectorEventLoop"]


def main() -> None:
    port, cert, key, logfile = sys.argv[1:5]
    log = logging.getLogger("server")
    handler = logging.handlers.RotatingFileHandler(logfile, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    while True:
        log.info(f"{time.strftime('%Y-%m-%d %H:%M:%S')} starting the Admin Server on port {port}")
        proc = subprocess.Popen(command(port, cert, key), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace")
        threading.Thread(target=watch, args=(proc, int(port), log), daemon=True).start()
        for line in proc.stdout:
            log.info(line.rstrip())
        code = proc.wait()
        log.info(f"{time.strftime('%Y-%m-%d %H:%M:%S')} the Admin Server stopped (exit {code}); starting again in 10 s")
        time.sleep(10)


if __name__ == "__main__":
    main()

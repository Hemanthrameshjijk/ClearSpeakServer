"""The call form model on this Admin Server: answers the call form (and questions asked about one call) from a call's
transcript as stored here, without the agent's PC.

The same small local model the PCs use (Qwen3.5-2B, 4-bit, through llama.cpp's `llama-server`), in the data folder's
`form_model` folder (llama-server.exe, its DLLs and one .gguf; `install.ps1 -FormModel <folder>` copies it there). Nothing
leaves this server. It reads the transcript as stored here, where card and phone numbers are already masked, so it
cannot give those back (the PC's own fill can). One call at a time on a background thread; the model is started on
first use and stopped after 10 idle minutes to give its memory (about 3 GB) back. The answer is kept as a `call.form`
event of the call (source "server"), the same as a form the PC sends, so the call page shows the newest of the two."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from ..config import settings
from . import formfill

IDLE_STOP_S = 1800  # 30 idle minutes: the next question about a call read earlier stays quick
CONTEXT = 16384
SYNC = False  # tests: run the job on the calling thread

_lock = threading.Lock()  # one model, one job at a time
_server: dict = {}
JOBS: dict[str, dict] = {}  # call key -> {"started": unix s, "asked": n}; removed when done


def model_dir() -> Path:
    return Path(os.environ.get("CLEARSPEAK_FORM_MODEL_DIR") or Path(settings.data_dir) / "form_model")


def find_model() -> tuple[Path, Path] | None:
    d = model_dir()
    exe = d / ("llama-server.exe" if os.name == "nt" else "llama-server")
    ggufs = sorted(d.glob("*.gguf")) if d.is_dir() else []
    return (exe, ggufs[0]) if exe.is_file() and ggufs else None


def available() -> bool:
    return find_model() is not None


def transcript_text(segments: list) -> str:
    """The whole call as the model reads it (see formfill.whole)."""
    return formfill.whole(formfill.lines_of(segments))


def answer_call(fields: list[dict], segments: list, ask, unsure: set | None = None) -> tuple[dict, dict]:
    """(answers, quotes) for these questions about this call. `ask(body) -> dict | None` sends one request to the model
    (None: its reply could not be read).
    1. One request over the whole call (the transcript the page's head start may already have read): the summary, the
       details and the choices (reason, services). A call too long for the model is read in parts.
    2. Yes/no and free-text questions over short pieces of the call, with the summary, each answer with a quote that
       must be in the call; "yes" anywhere wins (formfill.in_pieces).
    3. The details patterns can find (phone, email, ZIP, state, city, street) from the last mention in the call, over
       the model's (formfill.detail_rules).
    The keys of the questions a broken reply left without a sure answer are added to `unsure` (a "no" there is only a
    part of the call that could not be read, so it is left empty)."""
    lines = formfill.lines_of(segments)
    text = formfill.whole(lines)
    later = [f for f in fields if formfill.in_pieces(f)]
    first = [f for f in fields if f not in later]
    answers, quotes, broken = {}, {}, set()

    def run(group, bodies_and_texts):
        got = []
        for body, part in bodies_and_texts:
            reply = ask(body)
            if not isinstance(reply, dict) or not reply:
                broken.update(f["key"] for f in group)
                reply = None
            got.append(formfill.finish_whole(group, reply, part))
        return got[0] if len(got) == 1 else formfill.join_parts(group, got)

    if first:
        answers, quotes = run(first, [(formfill.whole_body(first, part), part) for part in formfill.parts(text)])
    if later:
        summary = next((answers[f["key"]] for f in first if formfill.is_summary(f) and answers.get(f["key"])), None)
        pieces = formfill.parts(text, formfill.PIECE_CHARS, formfill.PIECE_OVERLAP)
        a, q = run(later, [(formfill.pieces_body(later, p, summary), p) for p in pieces])
        answers.update(a)
        quotes.update(q)
    answers = formfill.apply_rules(fields, answers, formfill.detail_rules(lines), text)
    for f in fields:
        k = f["key"]
        if k not in broken:
            continue
        v = answers.get(k)
        if formfill.is_yes_no(f) and str(v).lower() != "yes":
            answers[k] = None  # "no" from the parts that were read is not "no" for the call
            quotes.pop(k, None)
        elif v not in (None, []) and not formfill.is_yes_no(f):
            continue  # another part (or a pattern) answered it
        if unsure is not None and (answers.get(k) in (None, [])):
            unsure.add(k)
    return {f["key"]: answers.get(f["key"]) for f in fields}, quotes


def _http(port: int, path: str, body: dict | None, timeout: float) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def _ensure_server() -> int:
    p = _server.get("proc")
    if p is not None and p.poll() is None:
        return _server["port"]
    found = find_model()
    if not found:
        raise RuntimeError("the form model is not installed on this server")
    exe, gguf = found
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cores = os.cpu_count() or 4
    threads = str(max(2, cores // 2))  # writing the answer: half the cores
    batch = str(max(2, cores - 1))  # reading the transcript (most of the time): all but one core, at below-normal priority
    flags = 0x08000000 | 0x00004000 if os.name == "nt" else 0  # no window, below-normal priority (the web pages first)
    proc = subprocess.Popen([str(exe), "-m", str(gguf), "--host", "127.0.0.1", "--port", str(port), "-t", threads, "-tb", batch,
                             "-c", str(CONTEXT), "-np", "1", "--jinja", "--no-webui", "--reasoning", "off"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
    _server.update(proc=proc, port=port)
    t0 = time.time()
    while time.time() - t0 < 300:
        if proc.poll() is not None:
            raise RuntimeError("the form model stopped while starting")
        try:
            _http(port, "/health", None, 2)
            return port
        except OSError:
            time.sleep(0.5)
    proc.kill()
    raise RuntimeError("the form model did not start in 5 minutes")


def _idle_stopper() -> None:
    while True:
        time.sleep(30)
        with _lock:
            p = _server.get("proc")
            if p is not None and p.poll() is None and time.time() - _server.get("used", 0) > IDLE_STOP_S:
                p.kill()
                _server.clear()


threading.Thread(target=_idle_stopper, name="form-model-idle", daemon=True).start()


_warm: dict = {}  # "key": the call read last, "busy": a read in progress


def warm(key: str, segments: list) -> None:
    """Starts reading this call's transcript in the background (the admin opened its page), so a question asked a little
    later is answered in seconds: llama-server keeps what it read. Skipped while the model is busy or already holds this
    call."""
    if SYNC or not available() or _warm.get("busy") or _warm.get("key") == key or JOBS:
        return
    text = transcript_text(segments)
    if not text:
        return
    _warm["busy"] = True

    def run():
        try:
            if not _lock.acquire(timeout=1):
                return
            try:
                port = _ensure_server()
                body = formfill.whole_body([{"key": "x", "label": "", "type": "text"}], formfill.parts(text)[0])
                body.pop("response_format")
                body["max_tokens"] = 1
                _http(port, "/v1/chat/completions", body, 900)
                _server["used"] = time.time()
                _warm["key"] = key
            finally:
                _lock.release()
        except Exception:  # noqa: BLE001  (only a head start; the real question still works)
            pass
        finally:
            _warm["busy"] = False

    threading.Thread(target=run, name="form-model-warm", daemon=True).start()


def ask(body: dict) -> dict | None:
    """One request to the model (blocking; one at a time): the JSON object it answered, or None when the reply is
    cut off, malformed or empty (its questions are then not answered, never answered "no")."""
    with _lock:
        port = _ensure_server()
        _server["used"] = time.time()
        r = _http(port, "/v1/chat/completions", body, 900)
        _server["used"] = time.time()
    content = str(r["choices"][0]["message"].get("content") or "")
    start, end = content.find("{"), content.rfind("}")
    try:
        got = json.loads(content[start : end + 1]) if start >= 0 else None
    except ValueError:  # cut off or malformed: no answers from this request, the others still count
        return None
    return got if isinstance(got, dict) and got else None


def pick_form(events: list) -> tuple:
    """(the `call.form` event to show and to build on, a note) from a call's events, newest first. A failed fill is
    not a form: the newest good one is shown (with a note that the last try failed) and kept by the next question.
    A form the agent checked beats a newer model fill, unless that fill was built on it (it kept the checked
    answers)."""
    evs = [e for e in events if isinstance(getattr(e, "body", None), dict)]
    good = [e for e in evs if e.body.get("status") != "failed"]
    if not good:
        return (evs[0] if evs else None), ""
    chosen = good[0]
    checked = next((e for e in good if e.body.get("reviewed")), None)
    if checked is not None and checked is not chosen and not chosen.body.get("checked_kept"):
        chosen = checked
    note = ""
    if evs[0] is not chosen and evs[0].body.get("status") == "failed":
        note = f"The last fill on this server failed ({str(evs[0].body.get('error') or 'no reason given')[:120]}); these are the answers from before."
    return chosen, note


def start_job(key: str, dev, call_id: str, fields: list[dict], asked: list[dict], segments: list, session_factory,
              before: dict | None = None) -> None:
    """Answers `fields` about this call on a background thread and stores them as the call's newest `call.form` event,
    joined to the answers it had (`before`, the body [`pick_form`] chose) so asking one question keeps the rest, and a
    checked form keeps its checked answers."""
    if key in JOBS:
        return
    JOBS[key] = {"started": time.time(), "asked": len(asked)}
    org_id, device_id, user_id = dev.org_id, dev.id, dev.user_id

    def run():
        from .models import AgentEvent

        body = {"call_id": call_id, "reviewed": False, "form": fields, "source": "server", "asked": [f["key"] for f in asked]}
        t0 = time.time()
        try:
            if not transcript_text(segments):
                raise RuntimeError("this call's transcript here is empty")
            unsure: set = set()
            answers, quotes = answer_call(fields, segments, ask, unsure)
            if fields and unsure >= {f["key"] for f in fields}:
                raise RuntimeError("the form model's reply could not be read (cut off or malformed); nothing was filled")
            body.update(status="done", fields=answers, quotes=quotes, model=find_model()[1].stem)
            if unsure:  # a part of the reply was broken: those answers are left empty and the form needs checking
                labels = [str(f.get("label") or f["key"]) for f in fields if f["key"] in unsure]
                body.update(status="review", unsure=sorted(unsure),
                            error=("Part of the model's reply could not be read, so these are not sure: " + ", ".join(labels))[:200])
            if before and before.get("status") in ("done", "partial", "review") and isinstance(before.get("fields"), dict):
                mine = {f["key"] for f in fields}
                # a question a broken reply left empty keeps the answer it had
                keep = {k for k in unsure if before["fields"].get(k) not in (None, [])}
                old = [f for f in before.get("form") or [] if isinstance(f, dict) and f.get("key") and f["key"] not in mine]
                body["form"] = old + fields
                if before.get("reviewed") or before.get("checked_kept"):
                    # the answers the agent checked stay; only the questions asked now are answered again
                    keep |= {k for k, v in before["fields"].items() if v not in (None, []) and k not in {f["key"] for f in asked}}
                    body["checked_kept"] = True
                body["fields"] = {**{k: v for k, v in before["fields"].items() if k not in mine or k in keep},
                                  **{k: v for k, v in body["fields"].items() if k not in keep}}
                old_q = before.get("quotes") if isinstance(before.get("quotes"), dict) else {}
                body["quotes"] = {**{k: v for k, v in old_q.items() if k not in mine or k in keep},
                                  **{k: v for k, v in body["quotes"].items() if k not in keep}}
                body["reviewed"] = False
        except Exception as e:  # noqa: BLE001  (shown on the page; the server goes on)
            body.update(status="failed", fields={}, error=str(e)[:200])
        body["secs"] = int(time.time() - t0)
        try:
            with session_factory() as db:
                db.add(AgentEvent(id=f"srv-{secrets.token_hex(12)}", org_id=org_id, device_id=device_id, user_id=user_id, seq=0,
                                  type="call.form", ts=int(time.time() * 1000), body=body))
                db.commit()
        finally:
            JOBS.pop(key, None)

    if SYNC:
        run()
    else:
        threading.Thread(target=run, name="form-model-job", daemon=True).start()

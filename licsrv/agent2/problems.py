"""What a PC's error events and status problems mean, in words an admin can act on: a level (red = bad, yellow = warn,
grey = info), a short title, the reason and what to do. Used by Reports, the person report, Overview and Alerts.

An "error" event's body is {"kind": ..., "message": ...} (the app's `server_link::events::error`). Apps before 0.3.4 also
sent their own start and stop as "error" events (kinds `engine.start` / `engine.stop`): those are notices, not errors,
and are never counted as errors. A kind this table does not know is shown as a red error with the PC's own message."""

from __future__ import annotations

BAD, WARN, INFO = "bad", "warn", "info"

# kind -> (level, title, fix). The reason is the PC's own message (it says what happened on that PC).
KINDS: dict[str, tuple[str, str, str]] = {
    "engine.start": (INFO, "ClearSpeak started", ""),
    "engine.stop": (INFO, "ClearSpeak was closed", ""),
    "crash": (BAD, "ClearSpeak crashed",
              "ClearSpeak restarts by itself. If it happens again, press Collect logs for this PC on Live agents and send them to "
              "ClearSpeak support."),
    "recording.caller_silent": (WARN, "Recording: caller side silent",
                                "The customer was not recorded. On the PC: in ClearSpeak's Speaker tab set Call audio source to none "
                                "(or switch Call audio off) when eyeBeam plays to the headset; keep automatic call recording on."),
    "recording.agent_silent": (WARN, "Recording: agent side silent",
                               "The agent was not recorded. On the PC: unmute ClearSpeak, and pick the headset as ClearSpeak's "
                               "microphone (not a cable)."),
    "recording.caller_capture": (BAD, "Recording: could not copy the call app's sound",
                                 "Windows did not let ClearSpeak copy the call app's sound. The PC needs Windows 10 version 2004 or "
                                 "later; restart the call app, then ClearSpeak."),
    "listen.refused": (WARN, "Live listen did not start", "Start listening while the agent is on a call (eyeBeam has the line open)."),
}

# Status problems a PC reports in its heartbeat (state "error" or "attention"): a phrase in the text -> (title, fix).
PROBLEMS: list[tuple[str, str, str]] = [
    ("compatibility", "PC not supported",
     "Run the compatibility check on the PC (ClearSpeak > Advanced). It needs 64-bit Windows 10/11 and a CPU with AVX2."),
    ("virtual microphone", "No virtual microphone",
     "Reinstall ClearSpeak on the PC (the installer adds the ClearSpeak Microphone), or install VB-Cable."),
    ("accent could not start", "Accent could not start",
     "Restart ClearSpeak on the PC. If it stays, the PC may be too slow for accent: try Low CPU mode."),
    ("background voice removal stopped", "Background voice removal stopped",
     "Restart ClearSpeak on the PC. If it happens often, the PC is too busy: close other programs or use Low CPU mode."),
    ("microphone sends no sound", "Microphone sends no sound",
     "Check the headset is plugged in, not muted in Windows, and that Windows privacy settings allow microphone access."),
    ("pre-shift", "Pre-shift check not done", "Ask the agent to run the pre-shift check in ClearSpeak before the first call."),
    ("saving cpu", "PC is struggling",
     "The reason is after \"PC:\" (the programs using the CPU and memory). Close or limit those programs (many browser tabs, a "
     "second call app, Windows updates), keep the laptop plugged in, and out of battery saver. The accent stays on; Studio and "
     "live Transcript pause until the PC keeps up. If it stays, this PC needs more CPU cores or memory."),
]


def event(body: dict | None) -> dict:
    """An error event as {"level", "title", "why", "fix", "kind"}."""
    b = body if isinstance(body, dict) else {}
    kind = str(b.get("kind") or "")[:60]
    why = str(b.get("message") or "")[:300]
    level, title, fix = KINDS.get(kind, (BAD, kind or "Error", ""))
    if not fix and level != INFO:
        fix = "Press Collect logs for this PC on Live agents to see what happened around this time."
    return {"level": level, "title": title, "why": why, "fix": fix, "kind": kind}


def counts(body: dict | None) -> bool:
    """Whether an error event is a real problem (red or yellow), not a start/stop notice."""
    return event(body)["level"] != INFO


def status(problem: str, state: str) -> dict:
    """A heartbeat problem ("error" or "attention" state) as {"level", "title", "why", "fix"}."""
    text = (problem or "").strip()
    level = BAD if state == "error" else WARN
    low = text.lower()
    for phrase, title, fix in PROBLEMS:
        if phrase in low:
            return {"level": level, "title": title, "why": text, "fix": fix}
    if not text:
        if state == "error":
            return {"level": level, "title": "PC error", "why": "The PC did not say why (ClearSpeak older than 0.3.4).",
                    "fix": "Update ClearSpeak on this PC, or press Collect logs for this PC on Live agents."}
        return {"level": level, "title": "Needs attention", "why": "The PC did not say why (ClearSpeak older than 0.3.4).",
                "fix": "Usually a pre-shift check not done, or a slow PC. Update ClearSpeak on this PC to see the reason."}
    return {"level": level, "title": "PC error" if state == "error" else "Needs attention", "why": text,
            "fix": "Press Collect logs for this PC on Live agents to see what happened."}


HISTORY_TYPES = ("error", "status.problem", "status.cleared")


def history(rows, live_now: set[str] | frozenset = frozenset()) -> list[dict]:
    """Errors and warnings over time, newest first. `rows` are events oldest first as (ts, device_id, user_id, type, body)
    of HISTORY_TYPES; `live_now` holds the PCs online that report a problem right now.

    An "error" event is one moment. A "status.problem" (recorded by the server when a PC's heartbeat starts reporting a
    problem) lasts until that PC's next "status.cleared" or "status.problem": its "until" is that time; "now" is True when
    the PC still reports it. Each row: {"ts", "until", "now", "lasting", "level", "title", "why", "fix", "kind", "device_id", "uid"}."""
    out, open_ = [], {}
    for ts, dev, uid, typ, body in rows:
        b = body if isinstance(body, dict) else {}
        if typ == "error":
            w = event(b)
            if w["level"] != INFO:
                out.append({**w, "ts": ts, "until": None, "now": False, "lasting": False, "device_id": dev, "uid": uid})
        elif typ in ("status.problem", "status.cleared"):
            prev = open_.pop(dev, None)
            if prev is not None:
                prev["until"] = ts
            if typ == "status.problem":
                w = status(str(b.get("problem") or "")[:600], str(b.get("state") or ""))
                row = {**w, "kind": "status", "ts": ts, "until": None, "now": False, "lasting": True, "device_id": dev, "uid": uid}
                out.append(row)
                open_[dev] = row
    for dev, row in open_.items():
        row["now"] = dev in live_now
    out.reverse()
    return out


def took(ms: int) -> str:
    """How long a problem lasted, in words: "40 s", "12 min", "3 h 5 min", "2 days"."""
    s = max(0, int(ms // 1000))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    if s < 86400:
        return f"{s // 3600} h {s % 3600 // 60} min" if s % 3600 >= 60 else f"{s // 3600} h"
    return f"{s // 86400} day{'s' if s // 86400 != 1 else ''}"


# The speaker side (what the agent hears), as the PC reports it from ClearSpeak 0.3.5: heartbeat "speaker" keys and
# call-summary "features_pct" keys -> words.
SPEAKER_FEATURES = ((None, "call_audio", "Call audio (caller sound cleaned)"), ("nc", "spk_nc", "Caller noise removal"), ("bvc", "spk_bvc", "Caller background voices"),
                    ("studio", "spk_studio", "Caller studio voice"), ("echo", "echo", "Echo removal"),
                    ("shock", "shock", "Loud-sound protection"))


def speaker_now(state: dict | None) -> dict | None:
    """The speaker side from a heartbeat: {"on", "source", "model", "features": [(label, on)]}, or None (older app)."""
    sp = (state or {}).get("speaker")
    if not isinstance(sp, dict):
        return None
    feats = [(label, bool(sp.get(k))) for k, _, label in SPEAKER_FEATURES if k]
    return {"on": bool(sp.get("on")), "source": str(sp.get("source") or "")[:80], "model": str(sp.get("bvc_model") or "")[:40],
            "features": feats, "on_labels": [label for label, on in feats if on]}


def _num(v, lo: float = 0.0, hi: float = 1e9) -> float:
    try:
        return max(lo, min(hi, float(v)))
    except (TypeError, ValueError):
        return 0.0


def _apps(v, kind: type) -> list[tuple[str, float]]:
    out = []
    for item in v if isinstance(v, list) else []:
        if isinstance(item, list) and len(item) == 2 and isinstance(item[0], str):
            out.append((item[0][:60], kind(_num(item[1]))))
    return out[:5]


def health_now(state: dict | None) -> dict | None:
    """The PC's live system health from a heartbeat (ClearSpeak 0.3.9 and later), or None from an older app.

    {"cpu", "cs_cpu", "ram", "ram_total_mb", "ram_free_mb", "top_cpu": [(name, pct)], "top_ram": [(name, mb)], "power",
    "cores", "level" (ok / warn / bad), "verdict" (one line: why the PC is slow, or "Running normally"),
    "saving": {"step", "min", "why", "pauses"} or None}. The accent is never paused by CPU saving."""
    hl = (state or {}).get("health")
    if not isinstance(hl, dict):
        return None
    cpu, cs, ram = _num(hl.get("cpu"), 0, 100), _num(hl.get("clearspeak_cpu"), 0, 100), int(_num(hl.get("ram"), 0, 100))
    top_cpu, top_ram = _apps(hl.get("top_cpu"), float), _apps(hl.get("top_ram"), int)
    power, cores = str(hl.get("power") or "")[:60], int(_num(hl.get("cores"), 0, 1024))
    sv = (state or {}).get("saving") if isinstance((state or {}).get("saving"), dict) else {}
    step = int(_num(sv.get("step"), 0, 9))
    saving = None
    if step:
        pauses = {1: "Studio voice and live Transcript (Transcript catches up later)",
                  2: "Studio voice, live Transcript and caller background-voice removal",
                  3: "Studio voice, live Transcript, caller background-voice removal; the agent's voice uses light noise removal"}
        saving = {"step": step, "min": int(_num(sv.get("secs")) // 60), "why": str(sv.get("why") or "")[:120], "pauses": pauses.get(step, pauses[3])}
    reasons = []
    others = [f"{n} {p:.0f}%" for n, p in top_cpu if p >= 5]
    if cpu >= 75:
        reasons.append(f"CPU {cpu:.0f}% busy" + (f": {', '.join(others)}" if others else "") + f", ClearSpeak {cs:.0f}%")
    if ram >= 85:
        reasons.append(f"memory {ram}% used" + (f", most by {top_ram[0][0]} ({top_ram[0][1]} MB)" if top_ram else ""))
    if power.startswith("on battery") or "saver" in power:
        reasons.append(power)
    if 0 < cores <= 4 and (cpu >= 75 or step):
        reasons.append(f"only {cores} CPU cores")
    if saving and not reasons:
        reasons.append("the PC was briefly busy; it looks fine now" if cpu < 60 else f"CPU {cpu:.0f}%")
    level = "bad" if cpu >= 90 or ram >= 92 else "warn" if reasons else "ok"
    return {"cpu": cpu, "cs_cpu": cs, "ram": ram, "ram_total_mb": int(_num(hl.get("ram_total_mb"))), "ram_free_mb": int(_num(hl.get("ram_free_mb"))),
            "top_cpu": top_cpu, "top_ram": top_ram, "power": power, "cores": cores, "level": level,
            "verdict": "; ".join(reasons) if reasons else "Running normally", "saving": saving}

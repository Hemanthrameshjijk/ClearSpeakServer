"""A call recording with both sides in both ears.

ClearSpeak records a call as one stereo WAV: the agent on the left, the caller on the right. Played on one earbud, a
mono speaker or a phone, one side seems to be missing. `mixed()` makes a mono copy (left + right, clipped) next to the
data folder's other files, once per recording, so the browser can play and seek it like the original."""

from __future__ import annotations

import array
import os
import struct
import hashlib
import threading
import uuid
import warnings
from pathlib import Path

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        import audioop  # Python 3.12 (the Admin Server's): fast; gone in 3.13
    except ImportError:  # pragma: no cover
        audioop = None

CHUNK_FRAMES = 64 * 1024


def _data_chunk(f) -> tuple[int, int, int, int, int]:
    """(channels, rate, bits, data_offset, data_size) of a PCM WAV (data_size as the header says: 0 in a recording cut
    short, whose sound then runs to the end of the file)."""
    head = f.read(12)
    if len(head) < 12 or head[:4] != b"RIFF" or head[8:12] != b"WAVE":
        raise ValueError("not a WAV file")
    fmt = None
    while True:
        h = f.read(8)
        if len(h) < 8:
            raise ValueError("no sound data in the file")
        cid, size = h[:4], struct.unpack("<I", h[4:])[0]
        if cid == b"fmt ":
            body = f.read(size)
            if len(body) < 16:
                raise ValueError("the recording's format header is cut short")
            if size & 1:
                f.seek(1, os.SEEK_CUR)
            tag, ch, rate, _, _, bits = struct.unpack("<HHIIHH", body[:16])
            if tag not in (1, 0xFFFE) or bits != 16:
                raise ValueError("only 16-bit PCM recordings can be mixed")
            fmt = (ch, rate, bits)
        elif cid == b"data":
            if fmt is None:
                raise ValueError("no format before the sound data")
            return fmt[0], fmt[1], fmt[2], f.tell(), size
        else:
            f.seek(size + (size & 1), os.SEEK_CUR)


def _header(rate: int, n_bytes: int) -> bytes:
    return (b"RIFF" + struct.pack("<I", 36 + n_bytes) + b"WAVE" + b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
            + b"data" + struct.pack("<I", n_bytes))


def mix_file(src: Path, dst: Path) -> None:
    """Writes a mono 16-bit WAV of `src` (stereo or mono) to `dst`, through a temporary file of its own (a file being
    written is never served, and two makers never share one)."""
    tmp = dst.with_name(f"{dst.name}.{uuid.uuid4().hex}.part")
    try:
        _write_mix(src, tmp)
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


def _write_mix(src: Path, tmp: Path) -> None:
    with src.open("rb") as f:
        ch, rate, _, off, size = _data_chunk(f)
        if ch not in (1, 2):
            raise ValueError("only mono or stereo recordings can be mixed")
        frame = 2 * ch
        rest = src.stat().st_size - off
        total = (size if 0 < size <= rest else rest) // frame
        tmp.parent.mkdir(parents=True, exist_ok=True)
        with tmp.open("wb") as out:
            out.write(_header(rate, total * 2))
            left = total
            while left > 0:
                n = min(CHUNK_FRAMES, left)
                raw = f.read(n * frame)
                n = len(raw) // frame
                if n == 0:
                    break
                out.write(_to_mono(raw[: n * frame]) if ch == 2 else raw[: n * frame])
                left -= n


def _to_mono(raw: bytes) -> bytes:
    """Stereo 16-bit little-endian samples to mono: left + right, clipped."""
    if audioop is not None:
        return audioop.tomono(raw, 2, 1, 1)
    a = array.array("h")
    a.frombytes(raw)
    return array.array("h", (max(-32768, min(32767, a[i] + a[i + 1])) for i in range(0, len(a) - 1, 2))).tobytes()


KEEP_S = 2 * 86400  # a mixed copy is only for listening now: removed two days after it was last made


def mix_path(src: Path) -> Path:
    return src.with_name(src.stem + ".mix.wav")


_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _fresh(src: Path, dst: Path) -> bool:
    return dst.exists() and dst.stat().st_mtime >= src.stat().st_mtime


def mixed(src: Path) -> Path:
    """The mixed copy of `src`, next to it (made now if missing or older than the recording). One maker per
    recording at a time: a second request waits and then uses the copy the first one made."""
    dst = mix_path(src)
    if _fresh(src, dst):
        return dst
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(str(dst), threading.Lock())
    with lock:
        if not _fresh(src, dst):
            try:
                mix_file(src, dst)
            except PermissionError:
                # Windows: the old copy is still being sent to a browser, so it cannot be replaced. Serve it if usable.
                if not dst.exists():
                    raise
    with _LOCKS_GUARD:
        _LOCKS.pop(str(dst), None)
    return dst


def drop(src: str | Path | None) -> None:
    """Removes a recording's mixed copy (with the recording)."""
    if src:
        mix_path(Path(src)).unlink(missing_ok=True)


def sweep(root: Path, now: float) -> int:
    """Removes mixed copies older than KEEP_S under `root`; returns how many."""
    n = 0
    if root.exists():
        for p in [*root.rglob("*.mix.wav"), *root.rglob("*.mix.wav.*.part")]:
            try:
                if now - p.stat().st_mtime > KEEP_S:
                    p.unlink()
                    n += 1
            except OSError:
                pass
    return n

# ---- one call recorded in several files -----------------------------------------------------------------------------
# ClearSpeak can record one call in several files (it stopped while the caller was quiet and started again when they
# spoke). `joined()` lays the files on the call's time line, as the transcript is, in one WAV: silence where nothing
# was recorded, and where a file starts before the previous one ended (its pre-roll) that overlap is played once.

MAX_JOIN_S = 6 * 3600  # a time line longer than this is not a real call: the parts are shown one by one instead


def _fmt(path: Path) -> tuple[int, int, int, int]:
    """(channels, rate, data_offset, frames) of a 16-bit PCM WAV."""
    with path.open("rb") as f:
        ch, rate, _, off, size = _data_chunk(f)
    rest = path.stat().st_size - off
    return ch, rate, off, (size if 0 < size <= rest else rest) // (2 * ch)


def join_files(parts: list[tuple[Path, int | None]], dst: Path) -> None:
    """Writes the parts (path, start in ms on the call's time line, or None: right after the previous one) as one WAV
    to `dst`. All parts must have the same channels and rate. Through a temporary file, as `mix_file`."""
    info = [(_fmt(p), p, at) for p, at in parts]
    ch, rate = info[0][0][0], info[0][0][1]
    if any(i[0][0] != ch or i[0][1] != rate for i in info):
        raise ValueError("the parts of this call were recorded in different formats")
    frame = 2 * ch
    placed, end = [], 0
    for (_, _, off, frames), p, at in sorted(info, key=lambda i: (i[2] is None, i[2] or 0)):
        start = end if at is None else max(0, at * rate // 1000)
        skip = max(0, end - start)  # the overlap with what is already written
        if frames > skip:
            placed.append((p, off, start + skip, skip, frames - skip))
            end = max(end, start + frames)
    if end > MAX_JOIN_S * rate:
        raise ValueError("the parts of this call are too far apart")
    tmp = dst.with_name(f"{dst.name}.{uuid.uuid4().hex}.part")
    try:
        tmp.parent.mkdir(parents=True, exist_ok=True)
        with tmp.open("wb") as out:
            out.write(b"RIFF" + struct.pack("<I", 36 + end * frame) + b"WAVE" + b"fmt "
                      + struct.pack("<IHHIIHH", 16, 1, ch, rate, rate * frame, frame, 16) + b"data" + struct.pack("<I", end * frame))
            pos = 0
            for p, off, at, skip, n in placed:
                while pos < at:  # silence up to this part
                    k = min(CHUNK_FRAMES, at - pos)
                    out.write(bytes(k * frame))
                    pos += k
                with p.open("rb") as f:
                    f.seek(off + skip * frame)
                    while n > 0:
                        raw = f.read(min(CHUNK_FRAMES, n) * frame)
                        k = len(raw) // frame
                        if k == 0:
                            break
                        out.write(raw[: k * frame])
                        n -= k
                        pos += k
            while pos < end:  # a part shorter than its header said
                k = min(CHUNK_FRAMES, end - pos)
                out.write(bytes(k * frame))
                pos += k
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


def joined(parts: list[tuple[Path, int | None]], dst: Path) -> Path:
    """The joined copy at `dst` (made now if missing or older than any part); one maker at a time, as `mixed`."""
    def fresh() -> bool:
        return dst.exists() and all(dst.stat().st_mtime >= p.stat().st_mtime for p, _ in parts)
    if fresh():
        return dst
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(str(dst), threading.Lock())
    with lock:
        if not fresh():
            try:
                join_files(parts, dst)
            except PermissionError:
                if not dst.exists():
                    raise
    with _LOCKS_GUARD:
        _LOCKS.pop(str(dst), None)
    return dst


def sweep_joined(root: Path, now: float) -> int:
    """Removes joined copies (and their mixed copies) older than KEEP_S under `root`; returns how many."""
    n = 0
    if root.exists():
        for p in root.glob("*"):
            try:
                if p.is_file() and now - p.stat().st_mtime > KEEP_S:
                    p.unlink()
                    n += 1
            except OSError:
                pass
    return n


def call_parts(recs: list) -> list[tuple[Path, int | None]] | None:
    """The recordings of one call (AgentFile rows) as `join_files` parts, or None when they are not to be joined: one
    file only, a part still arriving or gone, or not all WAV."""
    recs = [r for r in recs if r is not None]
    if len(recs) < 2 or any(not r.complete or r.fmt != "wav" or not r.path or not Path(r.path).exists() for r in recs):
        return None
    starts = [r.start_ms for r in recs if r.start_ms]
    base = min(starts) if starts else 0
    order = sorted(recs, key=lambda r: (r.start_ms or 0, r.id))
    return [(Path(r.path), r.start_ms - base if r.start_ms and base else None) for r in order]


def joined_prefix(device_id: str, call_id: str) -> str:
    return hashlib.sha1(f"{device_id}/{call_id}".encode()).hexdigest()[:16]


def joined_name(recs: list) -> str:
    """The joined copy's file name: the call's, plus which files (and sizes) went into it."""
    recs = [r for r in recs if r is not None]
    which = hashlib.sha1("|".join(f"{r.id}:{r.size or 0}" for r in sorted(recs, key=lambda r: r.id)).encode()).hexdigest()[:10]
    return f"{joined_prefix(recs[0].device_id, recs[0].call_id or '')}-{which}.wav"


def drop_joined(root: Path, device_id: str, call_id: str) -> None:
    """Removes a call's joined copies (a part was deleted)."""
    if root.exists() and call_id:
        for p in root.glob(joined_prefix(device_id, call_id) + "-*"):
            p.unlink(missing_ok=True)

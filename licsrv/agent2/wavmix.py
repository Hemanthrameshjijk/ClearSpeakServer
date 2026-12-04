"""A call recording with both sides in both ears.

ClearSpeak records a call as one stereo WAV: the agent on the left, the caller on the right. Played on one earbud, a
mono speaker or a phone, one side seems to be missing. `mixed()` makes a mono copy (left + right, clipped) next to the
data folder's other files, once per recording, so the browser can play and seek it like the original."""

from __future__ import annotations

import array
import os
import struct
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
    """Writes a mono 16-bit WAV of `src` (stereo or mono) to `dst`, through a temporary file."""
    tmp = dst.with_suffix(".part")
    with src.open("rb") as f:
        ch, rate, _, off, size = _data_chunk(f)
        if ch not in (1, 2):
            raise ValueError("only mono or stereo recordings can be mixed")
        frame = 2 * ch
        rest = src.stat().st_size - off
        total = (size if 0 < size <= rest else rest) // frame
        dst.parent.mkdir(parents=True, exist_ok=True)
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
    os.replace(tmp, dst)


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


def mixed(src: Path) -> Path:
    """The mixed copy of `src`, next to it (made now if missing or older than the recording)."""
    dst = mix_path(src)
    if not dst.exists() or dst.stat().st_mtime < src.stat().st_mtime:
        mix_file(src, dst)
    return dst


def drop(src: str | Path | None) -> None:
    """Removes a recording's mixed copy (with the recording)."""
    if src:
        mix_path(Path(src)).unlink(missing_ok=True)


def sweep(root: Path, now: float) -> int:
    """Removes mixed copies older than KEEP_S under `root`; returns how many."""
    n = 0
    if root.exists():
        for p in root.rglob("*.mix.wav"):
            try:
                if now - p.stat().st_mtime > KEEP_S:
                    p.unlink()
                    n += 1
            except OSError:
                pass
    return n

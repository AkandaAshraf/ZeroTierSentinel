"""Generate the two desktop-shortcut icons. Pure stdlib: zlib + struct.

Sentinel  - a cyan ring (the perimeter) with one warm dot pressing against it.
Sessions  - stacked steel bars, one per live session.
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parent / "static"
SIZES = (256, 64, 48, 32, 16)
SS = 4  # supersampling factor for anti-aliasing

BG = (0x0A, 0x0F, 0x14)
CYAN = (0x3F, 0xD3, 0xC6)
AMBER = (0xFF, 0xB0, 0x20)
STEEL = (0x5E, 0x9B, 0xD1)
PANEL = (0x16, 0x22, 0x2C)


def _blend(dst, src, a):
    return tuple(int(round(d + (s - d) * a)) for d, s in zip(dst, src))


def _rounded_rect(x, y, w, h, r):
    """Signed-distance test for a rounded rectangle centred in the canvas."""
    def inside(px, py):
        dx = max(x - px, 0, px - (x + w))
        dy = max(y - py, 0, py - (y + h))
        # inset by radius then measure
        cx = min(max(px, x + r), x + w - r)
        cy = min(max(py, y + r), y + h - r)
        return ((px - cx) ** 2 + (py - cy) ** 2) <= r * r or (dx == 0 and dy == 0 and
                (x + r <= px <= x + w - r or y + r <= py <= y + h - r))
    return inside


def render_sentinel(n: int) -> bytes:
    """Return RGBA bytes for an n x n sentinel icon."""
    S = n * SS
    cx = cy = S / 2
    ring_r = S * 0.315
    ring_w = S * 0.085
    dot_r = S * 0.105
    dot_cx, dot_cy = cx + S * 0.30, cy - S * 0.235
    rr = _rounded_rect(S * 0.045, S * 0.045, S * 0.91, S * 0.91, S * 0.20)

    rows = []
    for yy in range(n):
        row = bytearray()
        for xx in range(n):
            acc_r = acc_g = acc_b = acc_a = 0.0
            for sy in range(SS):
                for sx in range(SS):
                    fx, fy = xx * SS + sx + 0.5, yy * SS + sy + 0.5
                    if not rr(fx, fy):
                        continue
                    col, a = BG, 1.0
                    d = ((fx - cx) ** 2 + (fy - cy) ** 2) ** 0.5
                    if abs(d - ring_r) <= ring_w / 2:
                        col = CYAN
                    dd = ((fx - dot_cx) ** 2 + (fy - dot_cy) ** 2) ** 0.5
                    if dd <= dot_r:
                        col = AMBER
                    acc_r += col[0]; acc_g += col[1]; acc_b += col[2]; acc_a += a
            tot = SS * SS
            if acc_a == 0:
                row += bytes((0, 0, 0, 0))
            else:
                row += bytes((int(acc_r / acc_a), int(acc_g / acc_a),
                              int(acc_b / acc_a), int(255 * acc_a / tot)))
        rows.append(bytes(row))
    return rows


def render_sessions(n: int) -> list[bytes]:
    S = n * SS
    rr = _rounded_rect(S * 0.045, S * 0.045, S * 0.91, S * 0.91, S * 0.20)
    bars = [(0.255, STEEL), (0.455, CYAN), (0.655, STEEL)]
    bar_h = S * 0.105
    bar_x0, bar_x1 = S * 0.235, S * 0.765
    dot_x = S * 0.175

    rows = []
    for yy in range(n):
        row = bytearray()
        for xx in range(n):
            acc_r = acc_g = acc_b = acc_a = 0.0
            for sy in range(SS):
                for sx in range(SS):
                    fx, fy = xx * SS + sx + 0.5, yy * SS + sy + 0.5
                    if not rr(fx, fy):
                        continue
                    col = BG
                    for frac, c in bars:
                        by = S * frac
                        if abs(fy - by) <= bar_h / 2:
                            if bar_x0 <= fx <= bar_x1:
                                col = PANEL if c is STEEL else c
                                # leading accent block
                                if fx <= bar_x0 + S * 0.10:
                                    col = c
                            elif ((fx - dot_x) ** 2 + (fy - by) ** 2) ** 0.5 <= bar_h * 0.42:
                                col = c
                    acc_r += col[0]; acc_g += col[1]; acc_b += col[2]; acc_a += 1.0
            tot = SS * SS
            if acc_a == 0:
                row += bytes((0, 0, 0, 0))
            else:
                row += bytes((int(acc_r / acc_a), int(acc_g / acc_a),
                              int(acc_b / acc_a), int(255 * acc_a / tot)))
        rows.append(bytes(row))
    return rows


def to_png(rows: list[bytes], n: int) -> bytes:
    raw = b"".join(b"\x00" + r for r in rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9))
            + chunk(b"IEND", b""))


def to_ico(pngs: list[tuple[int, bytes]]) -> bytes:
    head = struct.pack("<HHH", 0, 1, len(pngs))
    offset = 6 + 16 * len(pngs)
    entries, blobs = b"", b""
    for n, blob in pngs:
        entries += struct.pack("<BBBBHHII", n if n < 256 else 0, n if n < 256 else 0,
                               0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
        blobs += blob
    return head + entries + blobs


def build(name: str, renderer) -> Path:
    pngs = [(n, to_png(renderer(n), n)) for n in SIZES]
    path = OUT / f"{name}.ico"
    path.write_bytes(to_ico(pngs))
    return path


if __name__ == "__main__":
    for nm, fn in (("sentinel", render_sentinel), ("sessions", render_sessions)):
        p = build(nm, fn)
        print(f"{p}  {p.stat().st_size:,} bytes")

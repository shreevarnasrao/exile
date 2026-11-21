#!/usr/bin/env python3
"""Draw the Lockdown application icon in every size the app ships.

Pure standard library: no PIL. A jade rounded square (the accent #45c08c of
crates/lockdown-ui/ui/theme.slint) with a dark padlock, the same mark as the Windows icon,
the window and the tray.
Run from the repository root:

    python3 packaging/make-icon.py

Out (overwrites): packaging/icon.png (256 px), crates/lockdown-ui/ui/assets/lockdown-icon.png
(64 px), and packaging/windows/lockdown.ico (256, 48, 32 and 16 px).
"""

import struct
import zlib

SIZE = 256
SS = 4  # supersampling factor per axis

# Colours (r, g, b, a).
TRANSPARENT = (0, 0, 0, 0)
BG = (69, 192, 140, 255)  # jade, Theme.accent #45c08c
BG_EDGE = BG  # flat: no edge band
BODY = (11, 26, 19, 255)  # Theme.on-accent #0b1a13
BODY_DARK = BODY  # flat: no bottom band
SHACKLE = (11, 26, 19, 255)  # the same dark as the body
KEYHOLE = (69, 192, 140, 255)  # the same jade as the background


def clamp(v, lo, hi):
    return max(lo, min(hi, v))


def mix(a, b, t):
    """Blend two RGBA colours by t in [0, 1]."""
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(4))


def inside_rounded_rect(px, py, x0, y0, x1, y1, r):
    """True when the point (px, py) is inside the rounded rectangle."""
    if px < x0 or px > x1 or py < y0 or py > y1:
        return False
    # Distance to the inner sharp rectangle, zero inside it.
    cx = clamp(px, x0 + r, x1 - r)
    cy = clamp(py, y0 + r, y1 - r)
    return (px - cx) ** 2 + (py - cy) ** 2 <= r * r


def inside_circle(px, py, cx, cy, r):
    return (px - cx) ** 2 + (py - cy) ** 2 <= r * r


def sample(sx, sy):
    """Colour at a supersampled point (sx, sy) before averaging."""
    px = sx / SS
    py = sy / SS

    # Rounded background card.
    if not inside_rounded_rect(px, py, 4, 4, 252, 252, 56):
        return TRANSPARENT

    # Padlock body: rounded rectangle with a darker bottom band.
    body = inside_rounded_rect(px, py, 74, 128, 182, 214, 20)
    keyhole = inside_circle(px, py, 128, 166, 13) or (
        px >= 118 and px <= 138 and py >= 166 and py <= 194
    )
    if body:
        if keyhole:
            return KEYHOLE
        if py > 186:
            return BODY_DARK
        return BODY

    # Shackle: a ring around (128, 118), outer radius 46, tube 14.
    dx = px - 128
    dy = py - 118
    rr = dx * dx + dy * dy
    if rr <= 46 * 46 and rr >= 18 * 18 and py <= 128:
        return SHACKLE

    return BG_EDGE if (px < 12 or px > 244 or py < 12 or py > 244) else BG


def render(size=SIZE):
    """The icon at `size` px: the 256 px drawing, sampled at that scale."""
    scale = SIZE / size
    hi = [[0] * (size * SS * 4) for _ in range(size * SS)]
    # Flat list per row is slow in pure python at 1024x1024; build bytes directly.
    rows = []
    for sy in range(size * SS):
        row = []
        for sx in range(size * SS):
            row.append(sample(sx * scale, sy * scale))
        hi[sy] = row
    # Average each SS x SS block into one pixel.
    out = bytearray()
    for y in range(size):
        out.append(0)  # filter type 0 for this row, written below after the pixels
        row_bytes = bytearray()
        for x in range(size):
            r = g = b = a = 0
            for dy in range(SS):
                for dx in range(SS):
                    c = hi[y * SS + dy][x * SS + dx]
                    r += c[0]
                    g += c[1]
                    b += c[2]
                    a += c[3]
            n = SS * SS
            row_bytes += bytes((r // n, g // n, b // n, a // n))
        out += row_bytes
    return bytes(out)


def png_bytes(raw, size):
    def chunk(tag, data):
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    body = chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + body


def write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    print("wrote", path)


def ico_bytes(pngs):
    """A Windows .ico of PNG entries: [(size, png bytes)]."""
    head = struct.pack("<HHH", 0, 1, len(pngs))
    offset = 6 + 16 * len(pngs)
    entries = b""
    for size, data in pngs:
        side = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return head + entries + b"".join(d for _, d in pngs)


def main():
    pngs = {n: png_bytes(render(n), n) for n in (256, 64, 48, 32, 16)}
    write("packaging/icon.png", pngs[256])
    write("crates/lockdown-ui/ui/assets/lockdown-icon.png", pngs[64])
    write("packaging/windows/lockdown.ico", ico_bytes([(n, pngs[n]) for n in (256, 48, 32, 16)]))


if __name__ == "__main__":
    main()

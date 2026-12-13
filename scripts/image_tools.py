#!/usr/bin/env python3
"""Small stdlib-only image helpers for QEMU screenshot verification.

Subcommands:
  ppm2png <in.ppm> <out.png>
  metrics <in.png>
  compare <a.png> <b.png>
"""
import json
import struct
import sys
import zlib


def read_ppm(path):
    data = open(path, "rb").read()
    tokens = []
    i = 0
    while len(tokens) < 4:
        while i < len(data) and chr(data[i]) in " \t\r\n":
            i += 1
        if i < len(data) and data[i:i + 1] == b"#":
            while i < len(data) and data[i] not in (10, 13):
                i += 1
            continue
        start = i
        while i < len(data) and chr(data[i]) not in " \t\r\n":
            i += 1
        tokens.append(data[start:i].decode("ascii"))
    i += 1  # single whitespace after maxval
    magic = tokens[0]
    width = int(tokens[1])
    height = int(tokens[2])
    maxval = int(tokens[3])
    if magic not in ("P6", "P3"):
        raise ValueError(f"unsupported PPM magic {magic}")
    pixels = []
    if magic == "P6":
        raw = data[i:]
        step = 2 if maxval > 255 else 1
        need = width * height * 3 * step
        raw = raw[:need]
        if step == 1:
            vals = raw
        else:
            vals = bytes(raw[j] for j in range(0, len(raw), 2))
        for y in range(height):
            row = vals[y * width * 3:(y + 1) * width * 3]
            pixels.append([tuple(row[x * 3:x * 3 + 3]) for x in range(width)])
    else:
        vals = [int(v) for v in data[i:].split()]
        vals = vals[:width * height * 3]
        for y in range(height):
            row = vals[y * width * 3:(y + 1) * width * 3]
            pixels.append([tuple(row[x * 3:x * 3 + 3]) for x in range(width)])
    if maxval != 255:
        scale = 255.0 / maxval
        pixels = [[tuple(int(c * scale) for c in px) for px in row] for row in pixels]
    return width, height, pixels


def chunk(tag, payload):
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)


def write_png(path, width, height, pixels):
    raw = bytearray()
    for row in pixels:
        raw.append(0)
        for r, g, b in row:
            raw.extend((r & 255, g & 255, b & 255))
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw), 6))
    png += chunk(b"IEND", b"")
    open(path, "wb").write(png)


def paeth(a, b, c):
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def read_png(path):
    data = open(path, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos = 8
    width = height = bit_depth = color_type = interlace = None
    idat = bytearray()
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        tag = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + length]
        if tag == b"IHDR":
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(">IIBBBBB", payload)
        elif tag == b"IDAT":
            idat.extend(payload)
        pos += 12 + length
    if bit_depth != 8 or interlace != 0:
        raise ValueError(f"unsupported PNG bit_depth={bit_depth} interlace={interlace}")
    channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(color_type)
    if channels is None:
        raise ValueError(f"unsupported PNG color_type={color_type}")
    raw = zlib.decompress(bytes(idat))
    stride = width * channels
    rows = []
    prev = bytearray(stride)
    off = 0
    for _y in range(height):
        filt = raw[off]
        off += 1
        cur = bytearray(raw[off:off + stride])
        off += stride
        for x in range(stride):
            left = cur[x - channels] if x >= channels else 0
            up = prev[x]
            up_left = prev[x - channels] if x >= channels else 0
            if filt == 0:
                val = cur[x]
            elif filt == 1:
                val = (cur[x] + left) & 255
            elif filt == 2:
                val = (cur[x] + up) & 255
            elif filt == 3:
                val = (cur[x] + ((left + up) // 2)) & 255
            elif filt == 4:
                val = (cur[x] + paeth(left, up, up_left)) & 255
            else:
                raise ValueError(f"bad PNG filter {filt}")
            cur[x] = val
        rows.append(bytes(cur))
        prev = cur
    pixels = []
    for row in rows:
        out = []
        for x in range(width):
            px = row[x * channels:(x + 1) * channels]
            if channels == 1:
                out.append((px[0], px[0], px[0]))
            else:
                out.append((px[0], px[1], px[2]))
        pixels.append(out)
    return width, height, pixels


def metrics(path):
    width, height, pixels = read_png(path)
    sx = max(1, width // 180)
    sy = max(1, height // 120)
    total = 0
    nonblack = 0
    colors = set()
    bottom_total = 0
    bottom_nonblack = 0
    bottom_colors = set()
    bottom_row_hits = 0
    bottom_rows = 0
    center_total = 0
    center_nonblack = 0
    bottom_y = max(0, height - 56)
    for y in range(0, height, sy):
        row_nonblack = 0
        row_total = 0
        for x in range(0, width, sx):
            r, g, b = pixels[y][x]
            total += 1
            nb = (r + g + b) > 36
            if nb:
                nonblack += 1
            colors.add((r >> 4, g >> 4, b >> 4))
            if y >= bottom_y:
                bottom_total += 1
                row_total += 1
                if nb:
                    bottom_nonblack += 1
                    row_nonblack += 1
                bottom_colors.add((r >> 4, g >> 4, b >> 4))
            if height // 4 <= y < (3 * height) // 4:
                center_total += 1
                if nb:
                    center_nonblack += 1
        if y >= bottom_y and row_total:
            bottom_rows += 1
            if row_nonblack * 2 >= row_total:
                bottom_row_hits += 1
    return {
        "width": width,
        "height": height,
        "nonblack_pct": round(100.0 * nonblack / total, 2) if total else 0,
        "unique_colors": len(colors),
        "bottom_nonblack_pct": round(100.0 * bottom_nonblack / bottom_total, 2) if bottom_total else 0,
        "bottom_unique_colors": len(bottom_colors),
        # Fraction of sampled rows in the bottom 56px strip that are at
        # least half nonblack: a taskbar lights most rows across most of
        # the width, a centred dialog or boot text lights none.
        "bottom_rows_ge50_pct": round(100.0 * bottom_row_hits / bottom_rows, 2) if bottom_rows else 0,
        "center_nonblack_pct": round(100.0 * center_nonblack / center_total, 2) if center_total else 0,
    }


def compare(a_path, b_path):
    aw, ah, ap = read_png(a_path)
    bw, bh, bp = read_png(b_path)
    width = min(aw, bw)
    height = min(ah, bh)
    sx = max(1, width // 160)
    sy = max(1, height // 100)
    total = 0
    diff = 0
    for y in range(0, height, sy):
        for x in range(0, width, sx):
            ar, ag, ab = ap[y][x]
            br, bg, bb = bp[y][x]
            total += 1
            if abs(ar - br) + abs(ag - bg) + abs(ab - bb) > 36:
                diff += 1
    return {"diff_pct": round(100.0 * diff / total, 2) if total else 0, "width": width, "height": height}


def diff_bbox(a_path, b_path):
    """Bounding box of the changed region between two frames.

    Repair-47: the verifier closes covering windows by clicking
    their X button; Alt+F4 is unsafe with the PExplorer shell
    (run 174: Alt+F4 with desktop focus shut the guest down).
    Same sampling as compare(); returns None when nothing
    changed, else {x0, y0, x1, y1, width, height} in pixels.
    """
    aw, ah, ap = read_png(a_path)
    bw, bh, bp = read_png(b_path)
    width = min(aw, bw)
    height = min(ah, bh)
    sx = max(1, width // 160)
    sy = max(1, height // 100)
    x0 = y0 = None
    x1 = y1 = -1
    for y in range(0, height, sy):
        for x in range(0, width, sx):
            ar, ag, ab = ap[y][x]
            br, bg, bb = bp[y][x]
            if abs(ar - br) + abs(ag - bg) + abs(ab - bb) > 36:
                if x0 is None or x < x0:
                    x0 = x
                if y0 is None or y < y0:
                    y0 = y
                if x > x1:
                    x1 = x
                if y > y1:
                    y1 = y
    if x0 is None:
        return None
    return {"x0": x0, "y0": y0, "x1": min(x1 + sx, width - 1),
            "y1": min(y1 + sy, height - 1),
            "width": width, "height": height}


def main(argv):
    if len(argv) < 2:
        print("usage: image_tools.py ppm2png|metrics|compare ...", file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd == "ppm2png":
        width, height, pixels = read_ppm(argv[2])
        write_png(argv[3], width, height, pixels)
        print(json.dumps({"width": width, "height": height}))
        return 0
    if cmd == "metrics":
        print(json.dumps(metrics(argv[2])))
        return 0
    if cmd == "compare":
        print(json.dumps(compare(argv[2], argv[3])))
        return 0
    print(f"unknown command {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

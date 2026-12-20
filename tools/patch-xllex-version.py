#!/usr/bin/env python3
"""Repair-208: align XLLEX.DLL version resource to EXCEL.EXE.

Run 350 (user VMware) still pops "XLLEX.DLL missing or
corrupt" with the DLL staged at six locations (repairs
72/73/74 exhausted placement). Offline check: the slim
package's XLLEX.DLL is 16.0.4266.1001 while EXCEL.EXE is
16.0.5478.1002 -- a version-mismatched resource DLL. Excel
validates the lexicon version, so align XLLEX's
VS_VERSIONINFO (fixed info + string values, same-length
string patch) to the EXCEL.EXE version and assert readback.

Usage: patch-xllex-version.py <XLLEX.DLL> <X.Y.Z.W>
"""
import struct
import sys


def main() -> int:
    path, version = sys.argv[1], sys.argv[2]
    parts = [int(p) for p in version.split(".")]
    if len(parts) != 4:
        print(f"bad version {version}")
        return 2
    data = bytearray(open(path, "rb").read())
    # VS_FIXEDFILEINFO signature 0xFEEF04BD (little-endian).
    sig = struct.pack("<I", 0xFEEF04BD)
    idx = data.find(sig)
    if idx < 0:
        print("VS_FIXEDFILEINFO signature not found")
        return 3
    # Fixed info layout after signature: StrucVersion,
    # FileVersionMS, FileVersionLS, ProductVersionMS,
    # ProductVersionLS, ...
    ms = (parts[0] << 16) | parts[1]
    ls = (parts[2] << 16) | parts[3]
    for off in (idx + 8, idx + 12, idx + 16, idx + 20):
        data[off:off + 4] = struct.pack("<I", ms if off in (idx + 8, idx + 16) else ls)
    # String values: same-length UTF-16LE replacement of any
    # dotted-quad version string with the target version.
    target = version.encode("utf-16le")
    import re
    pat = re.compile(rb"(?:[0-9]\x00)+(?:\.\x00(?:[0-9]\x00)+){3}")
    patched = 0
    for m in pat.finditer(bytes(data)):
        if len(m.group(0)) == len(target):
            data[m.start():m.end()] = target
            patched += 1
    if patched == 0:
        print("no same-length version string patched")
        return 4
    open(path, "wb").write(bytes(data))
    # Readback assert.
    back = open(path, "rb").read()
    if struct.unpack_from("<I", back, idx + 8)[0] != ms:
        print("readback FileVersionMS mismatch")
        return 5
    if target not in back:
        print("readback version string missing")
        return 6
    print(f"XLLEX version aligned to {version} ({patched} strings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Pack release/windows files onto kablo-setup.exe stub with SHA-256 SFX trailer."""

import hashlib
import os
import struct
import sys
import zlib

FILES = [
    "kablo.exe",
    "kablo-daemon.exe",
    "kablo-gui.exe",
    "kablo-service.exe",
    "kablo.ico",
    "install.ps1",
    "uninstall.ps1",
]
MAGIC = b"KABLOSFX"


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: pack-setup.py <stub.exe> <package_dir> <output.exe>", file=sys.stderr)
        return 2

    stub_path, pkg_dir, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(stub_path, "rb") as f:
        stub = f.read()

    raw = bytearray()
    for name in FILES:
        path = os.path.join(pkg_dir, name)
        with open(path, "rb") as f:
            data = f.read()
        name_bytes = name.encode("utf-8")
        raw.extend(struct.pack("<H", len(name_bytes)))
        raw.extend(name_bytes)
        raw.extend(struct.pack("<Q", len(data)))
        raw.extend(data)

    compressor = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    compressed = compressor.compress(bytes(raw)) + compressor.flush()
    digest = hashlib.sha256(compressed).digest()
    trailer = struct.pack("<Q", len(compressed)) + digest + MAGIC

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(stub)
        f.write(compressed)
        f.write(trailer)

    size_mb = (len(stub) + len(compressed) + len(trailer)) / (1024 * 1024)
    print(f"Packed {out_path} ({size_mb:.2f} MiB, SHA-256 verified SFX)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

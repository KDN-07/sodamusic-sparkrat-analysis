#!/usr/bin/env python3
"""
analyze_drivers_dat.py — Static triage for high-entropy state files (drivers.dat / drivers.dat.0)
and XOR loop inspection in the disguised DLL (v6SNr\.7iiv0).

Includes:
- Shannon entropy & printable strings
- Zlib header carving
- Single-byte XOR brute-check using printable ratio
- Offset slice inspection (default DLL offsets from report: 4590592, 4590656)
"""

import argparse
import hashlib
import math
import re
import zlib
from collections import Counter
from pathlib import Path

PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")
ZLIB_HEADERS = (b"\x78\x01", b"\x78\x9c", b"\x78\xda")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b <= 126) / len(data)


def try_single_byte_xor(data: bytes):
    best = (0.0, 0, None)
    for key in range(1, 256):
        decoded = bytes(b ^ key for b in data)
        ratio = printable_ratio(decoded)
        if ratio > best[0]:
            best = (ratio, key, decoded[:64])
    return best


def carve_zlib(data: bytes):
    hits = []
    for idx in range(len(data) - 2):
        if data[idx:idx + 2] in ZLIB_HEADERS:
            try:
                out = zlib.decompress(data[idx:])
                if len(out) > 8:
                    hits.append((idx, len(out), out[:32]))
            except zlib.error:
                continue
    return hits


def main():
    ap = argparse.ArgumentParser(description="Analyze drivers.dat / XOR regions defensively")
    ap.add_argument("--file", type=Path, required=True)
    ap.add_argument(
        "--offset", type=int, action="append", default=[],
        help="Offset to inspect (repeatable)"
    )
    ap.add_argument(
        "--dll-mode", action="store_true",
        help="Include report XOR offsets 4590592 and 4590656"
    )
    ap.add_argument("--window", type=int, default=4096)
    args = ap.parse_args()

    data = args.file.read_bytes()
    offsets = list(args.offset)
    if args.dll_mode:
        offsets += [4590592, 4590656]

    print(f"[*] File: {args.file.name}")
    print(f"[*] Size: {len(data)} bytes")
    print(f"[*] MD5: {hashlib.md5(data).hexdigest()}")
    print(f"[*] SHA-256: {hashlib.sha256(data).hexdigest()}")
    print(f"[*] Entropy: {shannon_entropy(data):.3f}")

    strings = PRINTABLE_RE.findall(data[:500000])
    print(f"[*] Printable strings (first 500KB): {len(strings)} (showing up to 15)")
    for s in strings[:15]:
        print("    ", s.decode("latin1", errors="replace"))

    z_hits = carve_zlib(data)
    print(f"[*] Zlib candidate streams: {len(z_hits)}")
    for idx, size, preview in z_hits[:5]:
        print(f"    offset={idx} decompressed={size} preview={preview!r}")

    sample = data[: min(len(data), 4096)]
    ratio, key, _ = try_single_byte_xor(sample)
    print(f"[*] Best single-byte XOR on first 4KB: key=0x{key:02x} printable_ratio={ratio:.2f}")

    for off in offsets:
        if off >= len(data):
            print(f"[!] Offset {off} out of range")
            continue
        window = data[off:off + args.window]
        print(f"\n[+] Window @ offset {off} (size={len(window)})")
        print(f"    Entropy: {shannon_entropy(window):.3f}")
        print(f"    Preview hex: {window[:32].hex()}")
        print(f"    Preview ascii: {window[:64]!r}")


if __name__ == "__main__":
    main()

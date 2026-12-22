#!/usr/bin/env python3
"""
inspect_carriers.py — Defensive inspector for disguised carriers dropped in C:\Drivers\
(.DLa PNG carrier, .7iiv0 DLL, Y2Tg2jr0.exe PE32+).

Verifies magic bytes, PNG chunks after IEND, PE section table and overlay entropy.
"""

import argparse
import hashlib
import json
import math
import struct
from collections import Counter
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
MZ_SIG = b"MZ"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def inspect_png(data: bytes) -> dict:
    if not data.startswith(PNG_SIG):
        return {"is_png": False}

    pos = 8
    chunks = []
    iend_end = None

    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        pos += 12 + length
        chunks.append(ctype.decode("latin1"))
        if ctype == b"IEND":
            iend_end = pos
            break

    info = {
        "is_png": True,
        "chunks": chunks,
        "iend_end_offset": iend_end,
        "trailing_bytes": len(data) - iend_end if iend_end else 0,
    }

    if iend_end and len(data) > iend_end:
        trailing = data[iend_end:]
        info["trailing_entropy"] = round(shannon_entropy(trailing), 3)
        info["trailing_md5"] = hashlib.md5(trailing).hexdigest()
        info["trailing_preview_hex"] = trailing[:32].hex()

    return info


def inspect_pe(data: bytes) -> dict:
    if not data.startswith(MZ_SIG) or len(data) < 0x40:
        return {"is_pe": False}

    pe_offset = struct.unpack("<I", data[0x3C:0x40])[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return {"is_pe": False}

    machine = struct.unpack("<H", data[pe_offset + 4:pe_offset + 6])[0]
    num_sections = struct.unpack("<H", data[pe_offset + 6:pe_offset + 8])[0]
    opt_header_size = struct.unpack("<H", data[pe_offset + 20:pe_offset + 22])[0]

    section_table = pe_offset + 24 + opt_header_size
    sections = []
    max_raw_end = 0

    for i in range(num_sections):
        off = section_table + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].rstrip(b"\x00").decode("latin1", errors="replace")
        virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack(
            "<IIII", data[off + 8:off + 24]
        )
        raw_end = raw_ptr + raw_size
        max_raw_end = max(max_raw_end, raw_end)
        sec_bytes = data[raw_ptr:raw_ptr + raw_size]
        sections.append({
            "name": name,
            "raw_ptr": raw_ptr,
            "raw_size": raw_size,
            "entropy": round(shannon_entropy(sec_bytes), 3) if sec_bytes else 0.0,
        })

    overlay_offset = max_raw_end
    overlay = data[overlay_offset:] if overlay_offset < len(data) else b""

    return {
        "is_pe": True,
        "machine": hex(machine),
        "num_sections": num_sections,
        "sections": sections,
        "overlay_offset": overlay_offset,
        "overlay_size": len(overlay),
        "overlay_entropy": round(shannon_entropy(overlay), 3),
        "overlay_md5": hashlib.md5(overlay).hexdigest() if overlay else None,
    }


def main():
    ap = argparse.ArgumentParser(description="Inspect disguised carrier files statically")
    ap.add_argument("--file", type=Path, required=True)
    args = ap.parse_args()

    data = args.file.read_bytes()
    print(f"[*] File: {args.file.name}")
    print(f"[*] Size: {len(data)} bytes")
    print(f"[*] SHA-256: {hashlib.sha256(data).hexdigest()}")
    print(f"[*] Full entropy: {shannon_entropy(data):.3f}")
    print(f"[*] Magic: {data[:8].hex()}")

    if data.startswith(PNG_SIG):
        print("[+] PNG carrier detected:")
        print(json.dumps(inspect_png(data), indent=2))
    elif data.startswith(MZ_SIG):
        print("[+] PE executable/DLL detected:")
        print(json.dumps(inspect_pe(data), indent=2))
    else:
        print("[!] Unknown/raw format (possibly encrypted or XORed carrier).")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
validate_iocs.py — Validates and defangs IOCs from the SodaMusic_x64.exe (Go SparkRAT) report.
"""

import argparse
import csv
import re
import sys

IOCS = [
    ("sha256", "d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92", "Primary SodaMusic_x64.exe"),
    ("sha256", "6dba980f4b3d5579a0f5e633271ab2e2bf45985993c287a90a8c06ef59f3c59c", "Dec 2 SodaMusic_x64.exe"),
    ("sha256", "edb99e7b02dc7d6fbe129060a9795b52ff535e9876eed0cb94b0f6967231c086", "Dec 19 InnoSetup/SparkRAT"),
    ("domain", "bn.ijnuesd.com", "Active WebSocket C2"),
    ("domain", "ivtiwj.cc", "Malicious domain"),
    ("domain", "nh.nbu4hr.com", "Cluster C2"),
    ("domain", "sx.nuihuw.com", "SparkRAT C2"),
    ("ipv4", "45.150.167.131", "AS201106 C2"),
    ("ipv4", "45.150.167.82", "AS201106 C2"),
    ("ja3", "35ffbe2daba5f224631a493c243351ec", "Go WebSocket client"),
    ("mutex", r"\BaseNamedObjects\RySfoFEEmCzJeQbOHGJMgFEz", "Custom loader mutex"),
]

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
JA3_RE = re.compile(r"^[0-9a-f]{32}$")


def is_valid(kind: str, value: str) -> bool:
    if kind == "sha256":
        return bool(SHA256_RE.match(value))
    if kind == "ipv4":
        return bool(IPV4_RE.match(value)) and all(
            0 <= int(p) <= 255 for p in value.split(".")
        )
    if kind == "ja3":
        return bool(JA3_RE.match(value))
    if kind == "domain":
        return "." in value and " " not in value
    if kind == "mutex":
        return value.startswith("\\")
    return bool(value)


def defang_value(kind: str, value: str) -> str:
    if kind in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    return value


def main():
    ap = argparse.ArgumentParser(description="Validate and export defanged IOCs")
    ap.add_argument(
        "--export-defanged", action="store_true",
        help="Write defanged CSV to stdout"
    )
    args = ap.parse_args()

    if args.export_defanged:
        writer = csv.writer(sys.stdout)
        writer.writerow(["type", "value_defanged", "context"])
        for kind, value, ctx in IOCS:
            writer.writerow([kind, defang_value(kind, value), ctx])
        return

    for kind, value, ctx in IOCS:
        ok = "OK" if is_valid(kind, value) else "INVALID"
        print(f"[{ok:7}] {kind:7} {defang_value(kind, value)}  ({ctx})")


if __name__ == "__main__":
    main()

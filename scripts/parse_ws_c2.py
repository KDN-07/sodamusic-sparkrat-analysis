#!/usr/bin/env python3
"""
parse_ws_c2.py - Defensive parser for the signed Go WebSocket C2 upgrade request
observed in the SodaMusic_x64.exe (Go SparkRAT variant) analysis.

Reference SHA-256:
d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92
"""

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SAMPLE_REQUEST = """GET /ws HTTP/1.1
Host: bn.ijnuesd.com
User-Agent: Go-http-client/1.1
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Key: 7Is7jkApW86kdZ5eIAWsuA==
Sec-WebSocket-Version: 13
UUID: 2874fe3a72a3923e09b47a10fc98b35d
X-Ts: 1797956757
X-Nonce: fcaa43caf9f94ac1cd23a31d659ef913
Key: 76ec7785804aa9a7c47d8769ad1a85eb687f006d888daa092bb361aa6c67c695
X-Auth-Ver: 1
X-Sign: 6ca8b6937893792a79cd4c76c9b20e4d97b8a5e0bb82e1c2f81f3705f34a3e1
"""

REQUIRED_HEADERS = [
    "Host",
    "User-Agent",
    "Upgrade",
    "UUID",
    "X-Ts",
    "X-Nonce",
    "Key",
    "X-Auth-Ver",
    "X-Sign",
]

HEX_LENGTHS = {
    "UUID": 32,
    "X-Nonce": 32,
    "Key": 64,
    "X-Sign": 64,
}


def parse_http_request(raw_text):
    lines = [line.strip() for line in raw_text.strip().splitlines() if line.strip()]
    request_line = lines[0]
    method, path, version = request_line.split(" ", 2)

    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    findings = {
        "request_line": {
            "method": method,
            "uri": path,
            "http_version": version,
        },
        "headers": headers,
        "indicators": {},
        "validation": {},
    }

    if "X-Ts" in headers and headers["X-Ts"].isdigit():
        ts = int(headers["X-Ts"])
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        findings["indicators"]["x_ts_utc"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    for hdr, expected_len in HEX_LENGTHS.items():
        val = headers.get(hdr, "")
        findings["validation"][hdr] = {
            "present": bool(val),
            "length": len(val),
            "expected_length": expected_len,
            "is_hex": bool(re.fullmatch(r"[0-9a-fA-F]+", val)),
        }

    if "Key" in headers:
        findings["indicators"]["key_sha256"] = hashlib.sha256(
            headers["Key"].encode()
        ).hexdigest()

    ua = headers.get("User-Agent", "")
    findings["indicators"]["go_client_detected"] = ua.startswith("Go-http-client/")

    findings["validation"]["missing_required_headers"] = [
        h for h in REQUIRED_HEADERS if h not in headers
    ]

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Parse signed Go WebSocket C2 upgrade request"
    )
    parser.add_argument(
        "--file",
        type=Path,
        help="Path to raw HTTP request text file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON output",
    )
    args = parser.parse_args()

    raw = args.file.read_text(errors="replace") if args.file else SAMPLE_REQUEST
    result = parse_http_request(raw)

    if args.json:
        print(json.dumps(result, indent=2))
        return

    print(
        "[+] URI: {} ({})".format(
            result["request_line"]["uri"],
            result["request_line"]["http_version"],
        )
    )
    print("[+] Host: {}".format(result["headers"].get("Host")))
    print("[+] User-Agent: {}".format(result["headers"].get("User-Agent")))
    print("[+] X-Ts (UTC): {}".format(result["indicators"].get("x_ts_utc", "N/A")))
    print("[+] Go Client: {}".format(result["indicators"].get("go_client_detected")))
    print("[+] Header validation:")

    for hdr, info in result["validation"].items():
        if hdr == "missing_required_headers":
            if info:
                print("    [!] Missing: {}".format(", ".join(info)))
            continue

        ok = (
            info["present"]
            and info["is_hex"]
            and info["length"] == info["expected_length"]
        )
        status = "OK" if ok else "CHECK"
        print(
            "    - {}: {} (len={}, expected={})".format(
                hdr,
                status,
                info["length"],
                info["expected_length"],
            )
        )


if __name__ == "__main__":
    main()

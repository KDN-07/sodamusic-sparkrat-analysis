#!/usr/bin/env python3
"""
hunt_cluster_patterns.py — Validates the cluster domain naming pattern observed
in the Dec 2026 SodaMusic/SparkRAT cluster and provides IOC defanging.
"""

import argparse
import re

DOMAIN_RE = re.compile(r"^(?P<sub>[a-z]{2})\.(?P<mid>[a-z0-9]{6,7})\.com$")

KNOWN_CLUSTER = {
    "bn.ijnuesd.com": "Active WebSocket C2 (this sample)",
    "nh.nbu4hr.com": "Shared cluster C2 (6dba980f... & Eyy_x64.exe)",
    "sx.nuihuw.com": "Related SparkRAT C2 (Acronis)",
}


def defang(value: str) -> str:
    return value.replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")


def check_domain(domain: str) -> dict:
    clean = domain.strip().lower().rstrip(".")
    m = DOMAIN_RE.match(clean)
    return {
        "domain": clean,
        "defanged": defang(clean),
        "matches_cluster_pattern": bool(m),
        "parts": m.groupdict() if m else None,
        "known_cluster_hit": KNOWN_CLUSTER.get(clean),
    }


def main():
    ap = argparse.ArgumentParser(description="Check cluster domain naming pattern and defang")
    ap.add_argument("--domain", action="append", default=[], help="Domain to check (repeatable)")
    args = ap.parse_args()

    domains = args.domain or list(KNOWN_CLUSTER.keys())
    for d in domains:
        res = check_domain(d)
        status = "MATCH" if res["matches_cluster_pattern"] else "NO-MATCH"
        print(f"[{status}] {res['defanged']}  (known={res['known_cluster_hit']})")
        if res["parts"]:
            print(f"    sub={res['parts']['sub']} mid={res['parts']['mid']}")


if __name__ == "__main__":
    main()

# 🛠️ Analysis & Triage Scripts — KDN-07

Defensive helper scripts written during the analysis of the trojanized `SodaMusic_x64.exe` (Go SparkRAT variant, SHA-256 `d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92`).

All scripts are **offline / static triage helpers** and do not initiate any outbound connection to C2 infrastructure.

## Scripts

| Script | Purpose | Report Section |
|---|---|---|
| `analyze_drivers_dat.py` | Shannon entropy, printable strings, Zlib carving, single-byte XOR check, DLL XOR offset inspection (`4590592`, `4590656`) | §2, §3 |
| `parse_ws_c2.py` | Parses the signed WebSocket HTTP/1.1 upgrade request (`X-Auth-Ver`, `X-Ts`, `X-Nonce`, `X-Sign`) | §5 |
| `inspect_carriers.py` | Magic-byte verification (`MZ` / PNG), PNG trailing bytes after `IEND`, PE section & overlay entropy | §2, §3 |
| `hunt_cluster_patterns.py` | Validates the `<2 chars>.<6–7 chars>.com` naming pattern and defangs cluster IOCs | §6 |
| `validate_iocs.py` | Validates hashes, IPv4, domains, JA3, and exports defanged IOC tables | §7 |

## Usage Examples

```bash
# Inspect high-entropy state file (drivers.dat / drivers.dat.0)
python3 scripts/analyze_drivers_dat.py --file /path/to/drivers.dat

# Inspect XOR loop regions inside the disguised DLL
python3 scripts/analyze_drivers_dat.py --file /path/to/v6SNr.7iiv0 --dll-mode

# Parse captured WebSocket C2 request headers
python3 scripts/parse_ws_c2.py --file /path/to/ws_request.http

# Inspect dropped carriers (.DLa PNG carrier, .7iiv0 DLL, Y2Tg2jr0.exe)
python3 scripts/inspect_carriers.py --file /path/to/9d8hlnYVce.DLa

# Check cluster domain naming pattern + defang
python3 scripts/hunt_cluster_patterns.py --domain bn.ijnuesd.com --domain nh.nbu4hr.com

# Validate and export defanged IOCs as CSV
python3 scripts/validate_iocs.py --export-defanged
```

## Sample Output

### `parse_ws_c2.py`

```text
[+] URI: /ws (HTTP/1.1)
[+] Host: bn.ijnuesd.com
[+] User-Agent: Go-http-client/1.1
[+] X-Ts (UTC): 2026-12-22 16:25:57 UTC
[+] Go Client: True
[+] Header validation:
    - UUID: OK (len=32, expected=32)
    - X-Nonce: OK (len=32, expected=32)
    - Key: OK (len=64, expected=64)
    - X-Sign: OK (len=64, expected=64)
```

### `hunt_cluster_patterns.py`

```text
[MATCH] bn[.]ijnuesd[.]com  (known=Active WebSocket C2 (this sample))
    sub=bn mid=ijnuesd
[MATCH] nh[.]nbu4hr[.]com  (known=Shared cluster C2 (6dba980f... & Eyy_x64.exe))
    sub=nh mid=nbu4hr
[MATCH] sx[.]nuihuw[.]com  (known=Related SparkRAT C2 (Acronis))
    sub=sx mid=nuihuw
```

### `validate_iocs.py --export-defanged`

```csv
type,value_defanged,context
sha256,d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92,Primary SodaMusic_x64.exe
domain,bn[.]ijnuesd[.]com,Active WebSocket C2
ipv4,45.150.167[.]131,AS201106 C2
ja3,35ffbe2daba5f224631a493c243351ec,Go WebSocket client
```

*KDN-07 | Analysis. Reverse Engineering. Research.*

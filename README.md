<div align="center">

# 🧬 Trojanized `SodaMusic_x64.exe` — Go SparkRAT Variant Analysis & IOCs

**Defensive Malware Analysis · Reverse Engineering · Threat Intelligence**

[![TLP](https://img.shields.io/badge/TLP-CLEAR-0078D4?style=for-the-badge&logo=securityscorecard&logoColor=white)](#)
[![Threat](https://img.shields.io/badge/Threat-SparkRAT%20%28Go%20Variant%29-B91C1C?style=for-the-badge&logo=virustotal&logoColor=white)](#)
[![Confidence](https://img.shields.io/badge/Confidence-High%20%28Payload%3A%20Mod--High%29-16A34A?style=for-the-badge)](#)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-2563EB?style=for-the-badge&logo=windows&logoColor=white)](#)
[![Analysis Date](https://img.shields.io/badge/Analyzed-2026--12--22-475569?style=for-the-badge&logo=clock&logoColor=white)](#)

**Analyst:** Amirhossein Abbasi — **KDN-07**  
*Analysis. Reverse Engineering. Research.*

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Amir%20Hossein%20KDN--07-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/amir-hossein-kdn/)
[![X / Twitter](https://img.shields.io/badge/X-@KDN07oX-000000?style=flat-square&logo=x&logoColor=white)](https://x.com/KDN07oX)
[![Root-Me](https://img.shields.io/badge/Root--Me-KDN07-1F2937?style=flat-square&logo=hackthebox&logoColor=white)](#)

</div>

---

> [!CAUTION]
> **Defensive & Ethical Research Notice**
> This report is published strictly for **defensive threat intelligence, detection engineering, incident response, and educational research**. No live malware binaries are hosted here. All dynamic observations were conducted inside an isolated sandbox environment. Indicators are shared under **TLP:CLEAR**.

---

## ⚡ Executive Summary (TL;DR)

| Field | Value |
|---|---|
| **Sample** | `SodaMusic_x64.exe` (`152,683,437` bytes / `145.61 MB`) |
| **SHA-256** | `d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92` |
| **Suspected Payload** | Rebranded / extended **SparkRAT** (`Go-http-client/1.1`, signed WebSocket C2) |
| **Delivery** | Trojanized ByteDance Soda Music (*汽水音乐*) InnoSetup/Delphi installer wrapper |
| **Primary C2** | `bn.ijnuesd.com/ws` (`101 Switching Protocols`, TLS JA3 `35ffbe2daba5f224631a493c243351ec`) |
| **Cluster Notes** | China-nexus / Chinese-speaking operator activity; public feeds often label this hash *SilverFox* / *ValleyRAT* due to shared delivery patterns |
| **Key Takeaway** | Manual extraction and wire-protocol inspection confirmed a **Go SparkRAT fork**, not classic C++ ValleyRAT — always verify feed auto-tags against the actual binary and protocol |

**MITRE ATT&CK Tactics Observed:**  
[![Execution](https://img.shields.io/badge/ATT%26CK-TA0002%20Execution-D97706?style=flat-square)](https://attack.mitre.org/tactics/TA0002/)
[![Defense Evasion](https://img.shields.io/badge/ATT%26CK-TA0005%20Defense%20Evasion-B91C1C?style=flat-square)](https://attack.mitre.org/tactics/TA0005/)
[![Command & Control](https://img.shields.io/badge/ATT%26CK-TA0011%20Command%20%26%20Control-7C3AED?style=flat-square)](https://attack.mitre.org/tactics/TA0011/)

---

## 📑 Contents

1. [Overview](#1-overview)
2. [Sample & Static Details](#2-sample--static-details)
3. [Execution Chain & Behavior](#3-execution-chain--behavior)
4. [Notable Evasion & Tradecraft](#4-notable-evasion--tradecraft)
5. [Network & WebSocket C2 Breakdown](#5-network--websocket-c2-breakdown)
6. [OSINT & Infrastructure Pivots](#6-osint--infrastructure-pivots)
7. [IOCs](#7-iocs)
8. [Benign / Sandbox Noise (Do Not Block)](#8-benign--sandbox-noise-do-not-block)
9. [Detection Rules (Sigma, YARA, Suricata)](#9-detection-rules-sigma-yara-suricata)
10. [Logging, Hunting & Triage Notes](#10-logging-hunting--triage-notes)
11. [References](#11-references)

---

**SHA-256:** `d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92`  
**Suspected Payload:** Rebranded/extended **SparkRAT** (Go WebSocket C2)  
**Cluster Notes:** China-nexus / Chinese-speaking operator activity; public feeds often label this hash *SilverFox* / *ValleyRAT* due to shared delivery patterns.

---

## 1. Overview

After pulling a fresh December 22, 2026 submission from Hybrid Analysis (`SodaMusic_x64.exe`, 145.61 MB, unsigned), I unpacked the installer wrapper and inspected its staged components manually. The binary was doing far more than dropping ByteDance's Soda Music (*汽水音乐*) client: under the hood, an InnoSetup/Delphi wrapper unpacks the legitimate NSIS installer alongside a separate staging set inside `C:\Drivers\` — including a 64-bit console loader (`Y2Tg2jr0.exe`), a companion DLL disguised as `.7iiv0`, and a `256×256` RGBA PNG renamed to `.DLa`.

By tracing the staging routine and reviewing the extracted loader (`Y2Tg2jr0.exe`) statically and dynamically, I confirmed that the sample tweaks Windows Firewall inbound rules with `netsh.exe`, triggers remote-process operations, and completes an authenticated WebSocket upgrade (`101 Switching Protocols`) to `bn.ijnuesd.com/ws`.

| Area | Assessment | Confidence |
|---|---|---|
| **Maliciousness** | Confirmed malicious installer behavior, firewall tampering, and active C2 session | **High** |
| **Payload Family** | Go-based **SparkRAT** variant (`Go-http-client/1.1` + signed `/ws` auth headers) | **Moderate–High** |
| **Infra Cluster** | Tied to active Dec 2026 cluster on `AS201106` (`45.150.167.131`) alongside `Eyy_x64.exe` and `6dba980f...` | **High** |
| **Actor Attribution** | Delivery looks similar to **SilverFox** lures; no code-level proof yet of a specific SilverFox crew | **Low–Moderate** |

> [!IMPORTANT]
> **Watch out for auto-tags:** MalwareBazaar and LGSRC tag this hash as *SilverFox* / *ValleyRAT*, which is easy to take at face value. After extracting `Y2Tg2jr0.exe` and inspecting the WebSocket handshake (`Go-http-client/1.1`, `UUID`, `Key`, `/ws`), the C2 client clearly matches a **Go SparkRAT fork**, not classic C++ ValleyRAT. Always verify feed labels against the binary and wire protocol.

---
---

## 🧪 Methodology & Lab Setup

This report combines manual static/dynamic inspection with sandbox
telemetry and open-source pivoting. The table below summarizes where each
finding came from.

| Layer | Tools / Sources | What Was Done |
|---|---|---|
| **Static Analysis** | `PE-bear`, `Detect It Easy`, `strings`, `YARA`, custom Python | PE header/overlay inspection, resource carving, version metadata and AppId comparison against `winget-pkgs`, Imphash/TLSH checks |
| **Dynamic Analysis** | Isolated sandbox (Hybrid Analysis / Falcon Sandbox), `Procmon`, `Process Hacker` `x64dbg` `IDA`| Process tree, file drops in `C:\Drivers\`, mutex/registry artifacts, firewall `netsh` modifications |
| **Network / TLS** | TLS/WebSocket capture review, JA3, DoH query logs | Signed WebSocket upgrade (`/ws`), header validation (`X-Auth-Ver`, `X-Ts`, `X-Nonce`, `X-Sign`), DoH MX lookup and CNAME pivot |
| **OSINT Pivoting** | Passive DNS, MalwareBazaar, CyberFortress, public SparkRAT write-ups | Cluster mapping on `AS201106`, sample overlap and naming pattern analysis |
| **Detection Engineering** | Sigma, YARA, Suricata | Rule authoring from extracted artifacts, mutexes and C2 handshake characteristics |
| **Automation / Scripts** | Python 3 (standard library only) | Offline triage helpers under [`scripts/`](./scripts/README.md) |

> [!NOTE]
> Auto-tags and third-party feeds (e.g., SilverFox / ValleyRAT) were
> cross-checked against the actual binary behavior and wire protocol before
> being included in this report.

---
## 2. Sample & Static Details

I performed static triage on the PE header, overlay, resources, and version metadata before matching the extracted artifacts against cluster samples.

| Field | Value |
|---|---|
| **Filename** | `SodaMusic_x64.exe` |
| **Format** | `PE32 executable for MS Windows 6.01 (GUI), Intel i386, 10 sections` (`InnoSetup` / `Embarcadero Delphi 11.x Alexandria` / `Turbo Linker 2.25`) |
| **Size** | `152,683,437` bytes (`145.61 MB`) |
| **Signature** | Unsigned *(TLS CA chains seen in sandbox logs are not PE signatures)* |
| **First Seen (UTC)** | `2026-12-22 16:23:27 UTC` |
| **SHA-256** | `d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92` |
| **SHA-1** | `d16191d87e78ac42dde69ad3dd2b6885697c633e` |
| **MD5** | `5cfa0faf00a9990fd1a5daa1a6ed5b81` |
| **SSDeep** | `3145728:VxdbikFnHxfLIZdDXA/uiA9coYysRAJOio1KMenf+x6DsL:DYzDXA/uJVDBJKQzmx6IL` |
| **Imphash** | `1b08038592ae0116db16432635820f8f` *(shared InnoSetup/Delphi stub — see note)* |
| **Vhash** | `0180a6666d5c0d5d151c006016z699zfaz1fz2` |
| **Authentihash** | `7757be0775b018ee00efec1cc8f2ab9e5f3940bba241c168f0d80179c5bf940b` |
| **TLSH** | `T11878332272CBA53EFD071634A63A1508983FB6B0F54B4E9689A04D6ECD386502D3FF57` |

**Key static findings from manual PE inspection:**
- **Overlay bloat:** Offset `751104`, size `151,932,333` bytes (**~99.5%** of the file), entropy `~8.0`, overlay MD5 `505ea27e7e6170d315b22baced67d018`.
- **Embedded PE:** YARA flagged an embedded PE inside `.rsrc` of `SodaMusic_x64.tmp`, which I carved and inspected alongside the staging routine.
- **Mismatched version metadata:** Claims `Westgate Systems` / `System Diagnostic Client` v`9.8.30.4732` while presenting a Chinese Soda Music UI.
- **Leftover template string:** Setup window displays `"Please wait while Setup installs mtstore on your computer."` (`mtstore`).
- **Legitimate AppId reused:** Uninstall registry key uses `{87285ABF-B326-46A4-B8BD-FFDD150917DE}_IS1`, the real ByteDance Soda Music AppId listed in Microsoft's `winget-pkgs`.

> [!WARNING]
> **Don't pivot blindly on Imphash:** `1b08038592ae0116db16432635820f8f` also shows up on a Dec 19 MalwareBazaar sample (`edb99e7b...`) with a `WARDENStealer` tag alongside `sparkrat`. That overlap comes from the **InnoSetup/Delphi stub**, not necessarily the inner payload.

---

## 3. Execution Chain & Behavior

By tracing the stub's file operations (`SodaMusic_x64.tmp`, PID `8780`), I mapped four `MoveFileW` calls inside `C:\Drivers\` and extracted the resulting loader, DLL, decoy installer, and PNG carrier:

```mermaid
flowchart TD
    A["SodaMusic_x64.exe<br/>(Unsigned InnoSetup / Delphi Wrapper)"] --> B["SodaMusic_x64.tmp (PID 8780)"]
    B -->|"MoveFileW"| C["C:\\Drivers\\5Wqx00T\\is-9EIV8.tmp<br/>➜ Y2Tg2jr0.exe (PE32+ x64 Console)"]
    B -->|"MoveFileW"| D["C:\\Drivers\\5Wqx00T\\is-U8SME.tmp<br/>➜ v6SNr\\.7iiv0 (PE32+ x64 DLL)"]
    B -->|"MoveFileW"| E["C:\\Drivers\\5SPupU\\is-VEGRM.tmp<br/>➜ installer.exe (NSIS Soda Music Decoy)"]
    B -->|"MoveFileW"| F["C:\\Drivers\\NCJd9Gdsy\\is-BEFC3.tmp<br/>➜ 9d8hlnYVce\\.DLa (256×256 RGBA PNG)"]
    C --> G["Writes drivers.dat / drivers.dat.0<br/>Mutex: RySfoFEEmCzJeQbOHGJMgFEz"]
    C --> H["DoH Lookup ➜ bn.ijnuesd.com<br/>Go WebSocket C2 (/ws → 101)"]
    E --> I["netsh.exe Allow TCP/UDP 'SodaMusic'<br/>Legit Telemetry ➜ mcs.zijieapi.com"]
    E --> J["taskkill /F /IM Y2Tg2jr0.exe /T<br/>(Multiple PID Termination Attempts)"]
```

### Observed UTC Timeline (2026-12-22)

```mermaid
timeline
    title Observed Execution & C2 Timeline (UTC)
    16:23:27 : SodaMusic_x64.exe starts in Falcon Sandbox
    16:25:56 : DoH MX lookup (/dns-query) for bn.ijnuesd.com → CNAME q3bhv5kd.lgctufs... (TTL 300)
    16:25:57 : Go WebSocket upgrade (X-Ts: 1797956757) to bn.ijnuesd.com/ws → 101 Switching Protocols
```

### Key Runtime & Binary Details

| Component | Notes |
|---|---|
| `is-9EIV8.tmp` → `Y2Tg2jr0.exe` | 64-bit console PE (6 sections); during static/dynamic review I matched **Djb2 hash** and **Zlib** signatures. Seen on PIDs `4516`, `6760`, `8912`, and `9152` — all hitting **PEB traversal** rules. Static AV labeled it clean, which is why no SHA-256 appears in the extracted-files list. |
| `is-U8SME.tmp` → `v6SNr\.7iiv0` | 64-bit DLL (7 sections) hiding behind random extension `.7iiv0`. I traced XOR loops at offsets `4590592` and `4590656`. |
| `is-BEFC3.tmp` → `9d8hlnYVce\.DLa` | `256×256` 8-bit RGBA PNG renamed to `.DLa`, matching the PNG carrier pattern seen in iZOOlogic's *Operation Ledger Notice* SparkRAT report. |
| `C:\Drivers\drivers.dat` & `.0` | High-entropy state/config files written by `Y2Tg2jr0.exe` (PID `9152`). |
| `installer.exe` (PID `5756`) | Adds inbound `TCP`/`UDP` Windows Firewall allow rules named `SodaMusic` via `netsh.exe`, calls `NtQueueApcThread`, and runs repeated `taskkill.exe /F /IM Y2Tg2jr0.exe /T`. |
| **Mutexes** | Custom: `\BaseNamedObjects\RySfoFEEmCzJeQbOHGJMgFEz` and `#setup`; `waitfor.exe` (PID `7320`): `\BaseNamedObjects\PP_7320`; benign Soda Music: `SodaMusic_Mutex_Install` and `SodaMusic_Mutex_UnInstall`. |
| **Registry** | `HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\UNINSTALL\{87285ABF-B326-46A4-B8BD-FFDD150917DE}_IS1` (`PUBLISHER: "Beijing Douyin Technology Co., Ltd."`, `DISPLAYVERSION: "3.9.0"`, `DISPLAYICON: "%LOCALAPPDATA%\Programs\Soda Music\SodaMusicLauncher.exe"`), `HKCU\SOFTWARE\BYTEDANCE\SODA MUSIC`, and `ZoneMap` flags (`PROXYBYPASS=0100000000`, `INTRANETNAME=0100000000`, `UNCASINTRANET=0100000000`, `AUTODETECT=0000000000`). |

---

## 4. Notable Evasion & Tradecraft

Below is a breakdown of the evasion tricks I mapped during static binary review and behavioral tracing, aligned with high-level [MITRE ATT&CK](https://attack.mitre.org/) tactics:

| Trick | Implementation | ATT&CK Tactic | Practical Impact |
|---|---|---|---|
| **Oversized High-Entropy Overlay** | `151.9 MB` (~99.5%) of entropy `~8.0` appended data | [Defense Evasion](https://attack.mitre.org/tactics/TA0005/) | Dodges mail/gateway/sandbox upload size caps and waters down static scoring. |
| **Real App Bundling + AppId Spoof** | Bundles genuine Soda Music NSIS installer and writes `{87285ABF-B326-46A4-B8BD-FFDD150917DE}_IS1` | [Defense Evasion](https://attack.mitre.org/tactics/TA0005/) | User gets a working music app while ByteDance telemetry (`mcs.zijieapi.com`) muddies sandbox logs. |
| **Random-Extension Staging** | Moves DLL to `v6SNr\.7iiv0` and PNG to `9d8hlnYVce\.DLa` inside `C:\Drivers\` | [Defense Evasion](https://attack.mitre.org/tactics/TA0005/) | Slips past file-monitoring rules watching only `.exe` / `.dll` / `.ps1`. |
| **API Hashing, XOR & PEB Walking** | `Djb2`, `Zlib`, XOR loops (`4590592`, `4590656`), and `PEB traversal` on 4 PIDs | [Execution](https://attack.mitre.org/tactics/TA0002/) / [Defense Evasion](https://attack.mitre.org/tactics/TA0005/) | Keeps API imports off the IAT and slows down static triage. |
| **APC Injection & Cleanup Loops** | `NtQueueApcThread` from `installer.exe` + repeated `taskkill /F /IM Y2Tg2jr0.exe /T` | [Execution](https://attack.mitre.org/tactics/TA0002/) / [Defense Evasion](https://attack.mitre.org/tactics/TA0005/) | Moves execution across threads/processes and tears down stale loader PIDs. |
| **DoH + Signed Go WebSocket C2** | Resolves `bn.ijnuesd.com` via `/dns-query`, upgrades TLS to WS (`101`) with `X-Auth-Ver`/`X-Nonce`/`X-Sign`/`X-Ts` | [Command and Control](https://attack.mitre.org/tactics/TA0011/) | Bypasses corporate DNS inspection and prevents unauthenticated replay/probing. |

> [!TIP]
> **Quick lab habit:** Don't trust file extensions in `C:\Drivers\`. Check the first two bytes (`MZ` / `4D 5A`) on every dropped file and inspect trailing bytes after `IEND` on PNGs like `.DLa`.

---

## 5. Network & WebSocket C2 Breakdown

Dissecting the decrypted WebSocket upgrade to `bn.ijnuesd.com/ws` gave the clearest indicator in the run: the `Go-http-client/1.1` user agent confirmed a **Go (Golang)** client rather than classic C++ `libwebsockets`.

```mermaid
sequenceDiagram
    participant Victim as Y2Tg2jr0.exe (Go Client)
    participant DoH as DNS-over-HTTPS Resolver
    participant C2 as bn.ijnuesd.com (TLS / WS)

    Note over Victim,DoH: 2026-12-22 16:25:56 UTC
    Victim->>DoH: DoH MX Query (/dns-query) for bn.ijnuesd.com
    DoH-->>Victim: CNAME → q3bhv5kd.lgctufs... (TTL 300)

    Note over Victim,C2: 2026-12-22 16:25:57 UTC (X-Ts: 1797956757 — +1s)
    Victim->>C2: TLS ClientHello (JA3: 35ffbe2daba5f224631a493c243351ec)
    C2-->>Victim: Short-term SSL Cert (13 days old / 89-day validity)
    Victim->>C2: GET /ws HTTP/1.1<br/>UA: Go-http-client/1.1<br/>UUID, Key, X-Ts, X-Nonce, X-Auth-Ver: 1, X-Sign
    C2-->>Victim: HTTP/1.1 101 Switching Protocols
```

```http
GET /ws HTTP/1.1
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
```

**What stood out when I verified the wire capture:**
- `X-Ts: 1797956757` equals **`2026-12-22 16:25:57 UTC`**, exactly **1 second** after the `16:25:56 UTC` DoH lookup for `bn.ijnuesd.com`.
- Standard SparkRAT uses `Go-http-client/1.1` + `UUID` + `Key` on `/ws`; this build layers `X-Auth-Ver: 1`, `X-Ts`, `X-Nonce`, and `X-Sign` on top for signed auth.
- `bn.ijnuesd.com` presented a fresh short-term cert (**13 days old**, **89-day validity**) paired with JA3 **`35ffbe2daba5f224631a493c243351ec`**.
- The DoH `MX` response returned a `CNAME` (`TTL 300`) pointing to `q3bhv5kd.lgctufs...` (truncated at 7 of 11 chars in the second label).
- Hex body `7B2265223A302C227363223A317D` from `mcs.zijieapi.com/v1/json` decodes cleanly to `{"e":0,"sc":1}` — normal ByteDance install telemetry.

> [!TIP]
> **Hunt the handshake, not just the domain:** Domains rotate fast (`bn.ijnuesd.com` → `nh.nbu4hr.com` → `sx.nuihuw.com`). Alerting on outbound non-browser `Go-http-client/*` WebSocket upgrades with `X-Auth-Ver` / `X-Nonce` / `X-Sign` headers lasts much longer than a static blocklist.

---

## 6. OSINT & Infrastructure Pivots

I pivoted across passive DNS, MalwareBazaar, CyberFortress, and public SparkRAT write-ups to map this sample onto a wider late-2026 cluster hosted on rented VPS infrastructure:

```mermaid
graph LR
    S1["SodaMusic_x64.exe<br/>d2aef63a... (2026-12-22)"] --> D1["bn.ijnuesd.com"]
    S2["SodaMusic_x64.exe<br/>6dba980f... (2026-12-02)"] --> D2["nh.nbu4hr.com"]
    S3["Eyy_x64.exe<br/>(2026-12-06, CyberFortress)"] --> D2
    D2 --> IP1["45.150.167.131<br/>AS201106 (Spartan Host)"]
    S1 -.->|"Shared ASN / Subnet"| IP2["45.150.167.82<br/>AS201106 (Spartan Host)"]
    IP1 --> SD1["66645.my & aqtxecqc.beer"]
    S4["edb99e7b...<br/>(2026-12-19, MalwareBazaar)"] -.->|"Shared Imphash<br/>InnoSetup/Delphi Stub"| S1
    AC["Acronis Report<br/>(Sep 2026, SparkRAT)"] --> D3["sx.nuihuw.com"]
```

| Sample / Report | Date | Overlap |
|---|---|---|
| `d2aef63a...` *(this sample)* | `2026-12-22` | `SodaMusic_x64.exe`, `bn.ijnuesd.com/ws`, `Go-http-client/1.1`, `X-Auth-Ver: 1` |
| `edb99e7b...` *(MalwareBazaar)* | `2026-12-19` | Tagged `installer sparkrat rat auto-sch delphi inno websocket`; shares stub Imphash `1b08038592ae0116db16432635820f8f` |
| `Eyy_x64.exe` *(CyberFortress)* | `2026-12-06` | Talks to **`45.150.167.131:443`** (`nh.nbu4hr.com`) using the exact same DoH resolvers (`223.5.5.5`, `1.0.0.1`, `1.1.1.1`) |
| `6dba980f...` *(MalwareBazaar / LGSRC)* | `2026-12-02` | Earlier `SodaMusic_x64.exe` calling **`nh.nbu4hr.com`** |
| *Operation Ledger Notice* *(iZOOlogic)* | `2026-09-09` | Rebranded SparkRAT in a 10-section 32-bit Delphi/InnoSetup wrapper with **EXE + DLL + PNG carrier** |
| Acronis Cambodia Cluster | `2026-08-26` | SparkRAT C2 `sx.nuihuw.com` (backup `nuihuw.top`); flagged SilverFox-like TTPs without confirmed code overlap |

**Domain naming pattern:** `bn.ijnuesd.com`, `nh.nbu4hr.com`, `sx.nuihuw.com` — all follow **`<2 lowercase letters>.<6–7 lowercase alphanumeric chars>.com`**.

**Attribution note:** Chinese lure branding (`汽水音乐`), `baidudns3133.top` CNAMEs (`aqtxecqc.beer`), and Alibaba DoH (`223.5.5.5`) point to a **Chinese-speaking / China-nexus operator environment**. Public feeds frequently tag these hashes *SilverFox* (*银狐*), yet without direct code reuse it's more accurate to track this as a **SparkRAT-based cluster borrowing SilverFox-style delivery**.

> [!NOTE]
> Hosting on `AS201106` (Spartan Host Ltd) or using Chinese consumer apps as lures doesn't by itself prove nation-state ties — financially motivated crews use the same cheap VPS providers and software lures.

---

## 7. IOCs

### Files & Hashes

| Type | Indicator | Notes |
|---|---|---|
| `SHA-256` | `d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92` | Primary sample (`SodaMusic_x64.exe`) |
| `SHA-1` | `d16191d87e78ac42dde69ad3dd2b6885697c633e` | Primary sample |
| `MD5` | `5cfa0faf00a9990fd1a5daa1a6ed5b81` | Primary sample |
| `Overlay MD5` | `505ea27e7e6170d315b22baced67d018` | High-entropy ~99.5% overlay |
| `SHA-256` | `6dba980f4b3d5579a0f5e633271ab2e2bf45985993c287a90a8c06ef59f3c59c` | Earlier Dec 2 `SodaMusic_x64.exe` |
| `SHA-256` | `edb99e7b02dc7d6fbe129060a9795b52ff535e9876eed0cb94b0f6967231c086` | Related Dec 19 InnoSetup/SparkRAT sample |
| `File Path` | `C:\Drivers\5Wqx00T\Y2Tg2jr0.exe` | Renamed from `is-9EIV8.tmp` |
| `File Path` | `C:\Drivers\5Wqx00T\v6SNr\.7iiv0` | Renamed from `is-U8SME.tmp` (x64 DLL) |
| `File Path` | `C:\Drivers\NCJd9Gdsy\9d8hlnYVce\.DLa` | Renamed from `is-BEFC3.tmp` (PNG carrier) |
| `File Path` | `C:\Drivers\drivers.dat` | High-entropy state/config file |
| `File Path` | `C:\Drivers\drivers.dat.0` | High-entropy state/config file |

### Host Artifacts

| Type | Indicator |
|---|---|
| `Mutex` | `\BaseNamedObjects\RySfoFEEmCzJeQbOHGJMgFEz` |
| `Mutex` | `\BaseNamedObjects\RySfoFEEmCzJeQbOHGJMgFEz#setup` |
| `Mutex` | `\BaseNamedObjects\PP_7320` *(seen on `waitfor.exe`)* |
| `Decoy String` | `Please wait while Setup installs mtstore on your computer.` |

### Network & TLS

| Type | Indicator | Context |
|---|---|---|
| `Domain` | `bn.ijnuesd.com` / `ijnuesd.com` | Active WebSocket C2 (`/ws`, `101 Switching Protocols`) |
| `Domain` | `ivtiwj.cc` | Malicious domain contacted during execution |
| `Domain` | `nh.nbu4hr.com` | Shared cluster C2 (`6dba980f...` & `Eyy_x64.exe`) |
| `Domain` | `sx.nuihuw.com` | Related SparkRAT C2 (Acronis) |
| `Domain` | `66645.my` | Passive DNS pivot on `AS201106` |
| `Domain` | `aqtxecqc.beer` | Passive DNS pivot (`CNAME r8ejnqs3.asia.baidudns3133.top`) |
| `IPv4` | `45.150.167.131` | `AS201106` (`Spartan Host Ltd`), `nh.nbu4hr.com` |
| `IPv4` | `45.150.167.82` | `AS201106` (`Spartan Host Ltd`) |
| `JA3` | `35ffbe2daba5f224631a493c243351ec` | Go WebSocket TLS client fingerprint |
| `Header Key` | `76ec7785804aa9a7c47d8769ad1a85eb687f006d888daa092bb361aa6c67c695` | Static/build-level auth `Key:` header |

### 🧾 Quick Machine-Readable IOC Export (CSV)

```csv
type,value,context
sha256,d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92,Primary SodaMusic_x64.exe
sha256,6dba980f4b3d5579a0f5e633271ab2e2bf45985993c287a90a8c06ef59f3c59c,Dec 2 SodaMusic_x64.exe
sha256,edb99e7b02dc7d6fbe129060a9795b52ff535e9876eed0cb94b0f6967231c086,Dec 19 InnoSetup/SparkRAT
domain,bn.ijnuesd.com,Active WebSocket C2
domain,ivtiwj.cc,Malicious domain
domain,nh.nbu4hr.com,Cluster C2
domain,sx.nuihuw.com,SparkRAT C2
ipv4,45.150.167.131,AS201106 C2
ipv4,45.150.167.82,AS201106 C2
ja3,35ffbe2daba5f224631a493c243351ec,Go WebSocket client
mutex,\BaseNamedObjects\RySfoFEEmCzJeQbOHGJMgFEz,Custom loader mutex
```

---

## 8. Benign / Sandbox Noise (Do Not Block)

> [!CAUTION]
> Keep these out of your blocklists and automated alerts to avoid breaking legitimate traffic or chasing sandbox artifacts.

| Artifact | Origin |
|---|---|
| `mcs.zijieapi.com/v1/json`, `api.toutiaoapi.com`, `maliva-mcs.byteoversea.com`, `www.qishui.com/downloadopen` | Legitimate ByteDance / Soda Music installer telemetry and update endpoints |
| `SodaMusic_Mutex_Install`, `SodaMusic_Mutex_UnInstall` | Legitimate Soda Music NSIS installer mutexes |
| `{87285ABF-B326-46A4-B8BD-FFDD150917DE}_IS1` | Legitimate ByteDance Soda Music AppId (`winget-pkgs`) |
| `rapidssl.com/mitmproxy-...`, `SSLKEYLOGFILE`, `CURL_CA_BUNDLE` (`.mitmproxy`), `DESKTOP-FVVF82A`, `HAPUBWS` / `hAdFgn4` | Hybrid Analysis sandbox host & TLS interception setup |
| `Let's Encrypt YR2`, `GlobalSign`, `DigiCert`, `SSL.com`, `TrustAsia` | System / TLS CA chain entries (not PE code-signing certs) |
| `1.1.1.1`, `1.0.0.1`, `223.5.5.5` (`dns.alidns.com`, `cloudflare-dns.com`) | Public DoH resolvers (monitor unexpected app-level DoH; don't blindly block) |

---

## 9. Detection Rules (Sigma, YARA, Suricata)

I translated the extracted artifacts, mutexes, and C2 handshake characteristics into actionable detection logic mapped to [**Execution**](https://attack.mitre.org/tactics/TA0002/), [**Defense Evasion**](https://attack.mitre.org/tactics/TA0005/), and [**Command and Control**](https://attack.mitre.org/tactics/TA0011/).

### Sigma

```yaml
title: Suspicious Installer Dropping Executable and Disguised Files in C:\Drivers
id: 6d4e2a10-8b3f-4f91-9e12-1a2b3c4d5e01
status: experimental
description: Detects suspicious installer activity creating or renaming temporary files to executables or disguised assets inside C:\Drivers.
date: 2026/12/22
tags:
    - attack.execution
    - attack.defense_evasion
logsource:
    category: file_event
    product: windows
detection:
    selection_path:
        TargetFilename|startswith: 'C:\Drivers\'
    selection_artifacts:
        TargetFilename|endswith:
            - '\Y2Tg2jr0.exe'
            - '\.7iiv0'
            - '\.DLa'
            - '\drivers.dat'
            - '\drivers.dat.0'
    condition: selection_path and selection_artifacts
level: high
```

```yaml
title: Suspicious SodaMusic Firewall Modification and Taskkill Activity
id: 7e5f3b21-9c40-4a02-af23-2b3c4d5e6f02
status: experimental
description: Detects netsh firewall allow rules for SodaMusic or forced termination of Y2Tg2jr0.exe observed during execution.
date: 2026/12/22
tags:
    - attack.defense_evasion
logsource:
    category: process_creation
    product: windows
detection:
    selection_firewall:
        Image|endswith: '\netsh.exe'
        CommandLine|contains|all:
            - 'advfirewall firewall add rule'
            - 'SodaMusic'
    selection_kill:
        Image|endswith: '\taskkill.exe'
        CommandLine|contains: 'Y2Tg2jr0.exe'
    condition: selection_firewall or selection_kill
level: high
```

```yaml
title: Suspicious SparkRAT-Style Custom Mutex Creation
id: 8f604c32-ad51-4b13-b034-3c4d5e6f7003
status: experimental
description: Detects creation of the custom mutex observed in the Y2Tg2jr0.exe execution chain.
date: 2026/12/22
tags:
    - attack.execution
logsource:
    category: pipe_created
    product: windows
detection:
    selection:
        PipeName|contains:
            - 'RySfoFEEmCzJeQbOHGJMgFEz'
    condition: selection
level: high
```

### YARA

```yara
rule MAL_SodaMusic_InnoSetup_Dropper {
    meta:
        description = "Detects the trojanized SodaMusic InnoSetup installer wrapper and related static artifacts"
        date = "2026-12-22"
        reference_sha256 = "d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92"
        tactics = "Execution, Defense Evasion"
    strings:
        $meta1 = "Westgate Systems" wide ascii
        $meta2 = "System Diagnostic Client" wide ascii
        $decoy = "Please wait while Setup installs mtstore on your computer." wide ascii
        $app1  = "SodaMusic_Mutex_Install" wide ascii
        $app2  = "87285ABF-B326-46A4-B8BD-FFDD150917DE" wide ascii
        $drop1 = "Y2Tg2jr0.exe" wide ascii
        $drop2 = "drivers.dat" wide ascii
    condition:
        uint16(0) == 0x5A4D and
        (
            ($meta1 and $meta2) or
            $decoy or
            (any of ($app*) and any of ($drop*))
        )
}

rule MAL_Go_SparkRAT_Y2Tg2jr0_Artifacts {
    meta:
        description = "Detects runtime strings, custom mutex, and WebSocket auth headers associated with the Go SparkRAT variant"
        date = "2026-12-22"
        tactics = "Execution, Command and Control"
    strings:
        $mtx1 = "RySfoFEEmCzJeQbOHGJMgFEz" wide ascii
        $mtx2 = "RySfoFEEmCzJeQbOHGJMgFEz#setup" wide ascii
        $hdr1 = "X-Auth-Ver" ascii
        $hdr2 = "X-Nonce" ascii
        $hdr3 = "X-Sign" ascii
        $hdr4 = "Go-http-client/1.1" ascii
        $c2_1 = "bn.ijnuesd.com" ascii
        $c2_2 = "nh.nbu4hr.com" ascii
        $c2_3 = "ivtiwj.cc" ascii
        $c2_4 = "sx.nuihuw.com" ascii
        $key  = "76ec7785804aa9a7c47d8769ad1a85eb687f006d888daa092bb361aa6c67c695" ascii
    condition:
        any of ($mtx*) or
        $key or
        (3 of ($hdr*) and any of ($c2_*))
}
```

### Suricata

```suricata
# Go WebSocket C2 handshake with custom signed auth headers (requires TLS inspection on HTTPS)
alert http any any -> any any (msg:"MALWARE SparkRAT Variant Go WebSocket C2 Handshake"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"/ws"; startswith; http.user_agent; content:"Go-http-client/1.1"; http.header; content:"Upgrade|3a| websocket"; nocase; content:"X-Auth-Ver|3a|"; content:"X-Nonce|3a|"; content:"X-Sign|3a|"; classtype:trojan-activity; sid:9100001; rev:1;)

# TLS JA3 fingerprint of the Go WebSocket client
alert tls any any -> any any (msg:"MALWARE Suspicious Go WebSocket C2 JA3 Fingerprint"; flow:established,to_server; ja3.hash; content:"35ffbe2daba5f224631a493c243351ec"; classtype:trojan-activity; sid:9100002; rev:1;)

# Known cluster C2 domains in TLS SNI
alert tls any any -> any any (msg:"MALWARE Known SodaMusic/SparkRAT Cluster Domain (ijnuesd.com)"; flow:established,to_server; tls.sni; content:"ijnuesd.com"; endswith; classtype:trojan-activity; sid:9100003; rev:1;)
alert tls any any -> any any (msg:"MALWARE Known SodaMusic/SparkRAT Cluster Domain (nbu4hr.com)"; flow:established,to_server; tls.sni; content:"nbu4hr.com"; endswith; classtype:trojan-activity; sid:9100004; rev:1;)
alert tls any any -> any any (msg:"MALWARE Known SodaMusic/SparkRAT Cluster Domain (ivtiwj.cc)"; flow:established,to_server; tls.sni; content:"ivtiwj.cc"; endswith; classtype:trojan-activity; sid:9100005; rev:1;)
alert tls any any -> any any (msg:"MALWARE Known SparkRAT Cluster Domain (nuihuw.com)"; flow:established,to_server; tls.sni; content:"nuihuw.com"; endswith; classtype:trojan-activity; sid:9100006; rev:1;)

# Static auth key header observed in decrypted request
alert http any any -> any any (msg:"MALWARE SparkRAT Variant Static Auth Key Header"; flow:established,to_server; http.header; content:"76ec7785804aa9a7c47d8769ad1a85eb687f006d888daa092bb361aa6c67c695"; classtype:trojan-activity; sid:9100007; rev:1;)

# Connections to shared AS201106 cluster IPs
alert ip any any -> [45.150.167.131,45.150.167.82] 443 (msg:"MALWARE Connection to Known SodaMusic/Eyy_x64 Shared C2 IP"; flow:established,to_server; classtype:trojan-activity; sid:9100008; rev:1;)
```

---

## 10. Logging, Hunting & Triage Notes

| Layer | What to Enable | What to Look For |
|---|---|---|
| **Endpoint (Sysmon / EDR)** | Full command lines, file create/rename inside `C:\Drivers\`, and image loads with unusual extensions (`.7iiv0`, `.DLa`). | `is-*.tmp` temp files renamed into non-standard folders outside `Program Files`, especially if they start with `MZ`. |
| **DNS / DoH** | Restrict direct outbound `443/tcp` to public DoH endpoints (`1.1.1.1`, `1.0.0.1`, `223.5.5.5`) from user endpoints. | Non-browser processes (`!= chrome/edge/firefox`) making HTTPS calls to `/dns-query`. |
| **Proxy / TLS** | SSL inspection for `Go-http-client/*` WebSocket upgrades; flag certs issued `<30 days` ago. | `101 Switching Protocols` paired with `X-Auth-Ver` / `X-Sign` headers or JA3 `35ffbe2daba5f224631a493c243351ec`. |
| **App Control** | Block **unsigned installers** >100 MB launched from `%TEMP%`, `Downloads`, or `C:\Drivers\` via WDAC / AppLocker. | Anytime `Overlay / Total Size` exceeds **90%** with entropy `~8.0` and mismatched publisher info, pull it for dynamic review. |
| **Firewall** | Alert on local inbound allow rules added via `netsh advfirewall` outside deployment accounts. | Inbound rules created within 60 seconds of a user launching an unsigned installer. |

**Quick IR checklist if you hit this host-side:**
1. Isolate the endpoint first — dump memory before killing `Y2Tg2jr0.exe` if you want the unpacked config.
2. Collect `C:\Drivers\`, `drivers.dat*`, any `.7iiv0`/`.DLa` files, and live sockets (`netstat -abno`).
3. Sweep the fleet for mutex `RySfoFEEmCzJeQbOHGJMgFEz`, JA3 `35ffbe2daba5f224631a493c243351ec`, and domains matching `<2 chars>.<6-7 chars>.com` hitting `/ws`.
4. Remove the `SodaMusic` inbound rules created via `netsh` during cleanup.

---

## 11. References

- [Hybrid Analysis / Falcon Sandbox (`d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92`)](https://hybrid-analysis.com/sample/d2aef63a9e98e4d6c42b926300b742f3a5fceec96c902390b33398d424135e92/6b2aa3f3bc4392b3390c1eec)
- [MalwareBazaar — Related `SodaMusic_x64.exe` (`6dba980f...`)](https://bazaar.abuse.ch/sample/6dba980f4b3d5579a0f5e633271ab2e2bf45985993c287a90a8c06ef59f3c59c/)
- [MalwareBazaar — Related SparkRAT / InnoSetup sample (`edb99e7b...`)](https://bazaar.abuse.ch/sample/edb99e7b02dc7d6fbe129060a9795b52ff535e9876eed0cb94b0f6967231c086)
- [CyberFortress — `Eyy_x64.exe` (`45.150.167.131` / `nh.nbu4hr.com`)](https://cyber-fortress.com/docs/result/index.php?id=6b15a20af1b7067be08c8570)
- [iZOOlogic — *Operation Ledger Notice: Rebranded SparkRAT Delivered Through an Image-Carried In-Memory Loader Chain*](https://izoologic.com/threat-advisory/operation-ledger-notice-rebranded-sparkrat-delivered-through-an-image-carried-in-memory-loader-chain/)
- [Acronis TRU — *Cambodia-focused cluster uses multi-stage infection chain (SparkRAT)*](https://www.acronis.com/en/tru/posts/cambodia-focused-cluster-uses-multi-stage-infection-chain-with-localized-lures/)
- [Microsoft `winget-pkgs` — Official ByteDance Soda Music manifest (`{87285ABF-B326-46A4-B8BD-FFDD150917DE}_is1`)](https://github.com/microsoft/winget-pkgs/blob/master/manifests/b/ByteDance/SodaMusic/3.1.2/ByteDance.SodaMusic.installer.yaml)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/)
- [LGSRC (`Lingggao/LGSRC`)](https://github.com/Lingggao/LGSRC)

---

---

<div align="center">

### 👤 About the Analyst

**Amirhossein Abbasi — KDN-07**  
Cybersecurity Researcher · Reverse Engineering · Malware Analysis · OSINT · Vulnerability Research

[![GitHub](https://img.shields.io/badge/GitHub-KDN--07-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/KDN-07)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Amir%20Hossein%20KDN--07-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/amir-hossein-kdn/)
[![X](https://img.shields.io/badge/X-@KDN07oX-000000?style=flat-square&logo=x&logoColor=white)](https://x.com/KDN07oX)

*KDN-07 | Analysis. Reverse Engineering. Research.*

</div>

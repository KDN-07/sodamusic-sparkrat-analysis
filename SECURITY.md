# Security Policy

## Scope

This repository contains **defensive malware analysis** artifacts:
indicators of compromise (IOCs), detection rules (Sigma, YARA, Suricata),
and offline static-triage scripts for a trojanized installer sample
(`SodaMusic_x64.exe` — Go SparkRAT variant).

No live malware samples are hosted here.

## Reporting Issues

If you find a bug, a false positive in a detection rule, or an incorrect
indicator, please open a GitHub Issue with:

- The affected file or rule name
- The relevant context (rule ID, hash, domain, etc.)
- A short description and reproduction details if applicable

For security-sensitive reports or takedown requests, please contact the
maintainer via the contact details listed on the GitHub profile
(`github.com/KDN-07`).

## Safety Notice

All dynamic observations were conducted inside an isolated sandbox
environment. Any reuse of these rules or scripts in production should be
tested in a controlled lab first.

*KDN-07 | Analysis. Reverse Engineering. Research.*

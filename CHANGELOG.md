# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse dnsmasq query lines, Unbound `query:` lines, BIND 9 query logs, and JSON lines with common field names.
- Detect long labels, long query names, high-entropy labels, TXT/NULL/ANY queries, parent-domain fan-out, and high-volume clients.
- Configurable thresholds and per-client summary.
- Text and JSON reports, plus `--fail-on-findings`.
- CLI entry point `dns-exfil-triage`.

[0.1.0]: https://github.com/noahv10fox-byte/dns-exfil-triage/releases/tag/v0.1.0

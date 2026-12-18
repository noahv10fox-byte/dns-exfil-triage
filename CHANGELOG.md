# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-18

### Added

- Added nested resolver JSON parsing with numeric query type mapping and additional client/name aliases.
- Added `encoded_subdomain` and `risky_qtype_burst` rules with the `--max-risky-queries` threshold.
- Added `--config` JSON settings and `--correlate` cross-finding correlation.
- Added severity summary trailer in text output and documented exit codes 0/1/2.

### Changed

- Added gate tests for external config, correlations, severity overrides, and exit codes; all repositories stay above 90% branch coverage.
- Updated README with new formats, rules, config examples, and declared limits.

## [0.2.0] - 2026-12-18

### Added

- Added Zeek `dns.log` TSV parser and `--input-format {auto,text,zeek}`.
- Added `zone_transfer_attempt`, `nested_label_depth`, `suspicious_tld`, and `base_domain_fanout` rules.
- Added `--max-domains` and `--max-label-depth` thresholds.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.3.0]: https://github.com/noahv10fox-byte/dns-exfil-triage/releases/tag/v0.3.0
[0.2.0]: https://github.com/noahv10fox-byte/dns-exfil-triage/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/dns-exfil-triage/releases/tag/v0.1.0

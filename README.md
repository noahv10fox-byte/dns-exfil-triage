# dns-exfil-triage

`dns-exfil-triage` is an offline Python CLI that triages DNS query logs for exfiltration and tunneling patterns. It detects long and high-entropy labels, TXT/NULL/ANY abuse, parent-domain fan-out, zone transfer attempts, and suspicious TLDs. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Supports dnsmasq query lines, Unbound `query:` lines, BIND 9 query logs, JSON lines, and Zeek `dns.log` TSV.
- **high** – long labels, long query names, high-entropy labels, TXT/NULL/ANY queries, high-volume clients, `base_domain_fanout` (many unique subdomains under one parent), and `zone_transfer_attempt` (AXFR/IXFR).
- **medium** – `suspicious_tld` for TLDs commonly abused for exfiltration.
- **low** – `nested_label_depth` when a name exceeds the configured label depth.
- Configurable thresholds with `--max-label-length`, `--min-entropy`, `--unique-subdomains`, `--max-queries`, `--max-domains`, and `--max-label-depth`.
- Per-client summary with rule, severity, and count.
- **medium** – `encoded_subdomain`: encoded-looking labels with mixed letters, digits, and entropy typical of DNS tunnels; **high** – `risky_qtype_burst`: repeated TXT/NULL/ANY queries per client (`--max-risky-queries`, default 10).

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

Plain text log lines, JSON lines, and Zeek `dns.log` TSV (`--input-format {auto,text,zeek}`). Zeek TSV skips `#` header lines and reads the standard `ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id query qclass qclass_name qtype qtype_name rcode ...` columns. Also parses nested resolver JSON wrappers (`query`, `dns`, `request`) with `query_name`/`q_name`/`srcaddr` keys and numeric query types; syslog-prefixed BIND, dnsmasq, and unbound lines are matched by the text parser.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
dns-exfil-triage dnsmasq.log unbound.log
dns-exfil-triage zeek-dns.log --input-format zeek --fail-on high
dns-exfil-triage queries.jsonl --min-severity medium --format sarif
dns-exfil-triage queries.log --write-baseline baseline.json
dns-exfil-triage queries.log --config policy.json --correlate --fail-on high
python -m dns_exfil_triage queries.log
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
dns-exfil-triage queries.log --write-baseline baseline.json
dns-exfil-triage queries.log --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `queries.log`:

```text
Dec 18 00:00:01 dnsmasq[1]: query[A] aGVsbG8gd29ybGQxMjM0NTY3ODkwMTIzNDU2.exfil.example from 10.0.0.5
Dec 18 00:00:02 dnsmasq[1]: query[TXT] aGVsbG8gd29ybGQxMjM0NTY3ODkwMTIzNDU2.exfil.example from 10.0.0.5
Dec 18 00:00:03 dnsmasq[1]: query[AAAA] cdn.example.net from 10.0.0.6
```

Command:

```bash
dns-exfil-triage queries.log
```

Output:

```text
Scanned 1 file(s): 3 quer(ies), 0 malformed line(s), 2 client(s), 1 flagged.
Findings (3):
  [MEDIUM] 10.0.0.5 encoded_subdomain: queries use encoded-looking labels typical of DNS tunnels examples=agvsbg8gd29ybgqxmjm0nty3odkwmtizndu2.exfil.example
  [MEDIUM] 10.0.0.5 high_entropy_label: long labels reach entropy 3.50 bits per character examples=agvsbg8gd29ybgqxmjm0nty3odkwmtizndu2.exfil.example
  [MEDIUM] 10.0.0.5 risky_qtype: TXT, NULL, or ANY queries are often used for DNS tunneling
Clients:
  10.0.0.5: queries=2 unique=1 max_label=36 max_entropy=4.41 risky=TXT=1 flagged=yes
  10.0.0.6: queries=1 unique=1 max_label=7 max_entropy=0.0 risky=none flagged=no
Summary: 3 finding(s) [high=0 medium=3 low=0], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=dns_exfil_triage --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- Statistics are computed over the whole input passed in one run; periodic thresholds apply to the complete file, not per time window.
- Entropy and fan-out checks are heuristics and can be noisy on CDNs, telemetry, or search services.
- Zeek TSV parsing expects the default tab-separated field order; custom `Log::default_field_separator` or field order is not supported.
- Encoded-label detection is entropy and charset based and will flag some legitimate CDN, tracking, or verification labels.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.

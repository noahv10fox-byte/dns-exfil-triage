# dns-exfil-triage

`dns-exfil-triage` is an offline Python CLI that triages DNS query logs for
exfiltration and tunneling patterns. It looks for long labels, high-entropy
labels, risky record types, many unique names under one parent domain, and
high-volume clients. Version **0.1.0**.

It reads local files only. It does not capture traffic, resolve names, or
contact the network.

## Input formats

- **dnsmasq:** `query[A] name.example from 10.0.0.5`
- **Unbound:** `info: query: 10.0.0.5 name.example. TXT IN`
- **BIND 9 query log:** `client @0x... 10.0.0.5#53001 (name.example): query: name.example IN A +E(0) (10.0.0.1)`
- **JSON lines:** objects with a client field (`client`, `src_ip`, `src`, `source`,
  or nested `id.orig_h`), a name field (`qname`, `query`, `domain`, `name`), and
  optional `qtype`/`type`/`record_type` and `timestamp`/`ts`/`time` fields.

Query names are lowercased and trailing dots are removed. Unknown lines are
counted as malformed.

## Checks

- **high – `domain_fanout`:** one client sends at least `--unique-subdomains`
  unique query names under the same parent domain.
- **medium – `high_entropy_label`:** a label of at least 16 characters reaches
  `--min-entropy` bits per character (default 3.5).
- **medium – `long_label`:** a label reaches `--max-label-length` characters
  (default 40).
- **medium – `long_qname`:** the full query name reaches 80 characters.
- **medium – `risky_qtype`:** TXT, NULL, or ANY queries.
- **medium – `high_volume`:** one client sends at least `--max-queries` queries
  (default 50).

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
dns-exfil-triage dns.log
dns-exfil-triage dns.log --json
dns-exfil-triage dns.log --unique-subdomains 5 --min-entropy 3.8
dns-exfil-triage dns.log --fail-on-findings
python -m dns_exfil_triage dns.log
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--max-label-length N` | Label length that triggers `long_label` (default: 40) |
| `--min-entropy F` | Entropy threshold from 0 to 8 for long labels (default: 3.5) |
| `--unique-subdomains N` | Unique names under one parent domain for fan-out (default: 8) |
| `--max-queries N` | Queries per client for `high_volume` (default: 50) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `dns.log` contained 8 long queries under `exfil.example`, 1 TXT query,
1 normal query from `10.0.0.6`, and 1 malformed line.

Command:

```bash
dns-exfil-triage dns.log
```

Real output:

```text
Scanned 1 file(s): 10 quer(ies), 1 malformed line(s), 2 client(s), 1 flagged.
Findings (4):
  [HIGH] 10.0.0.5 domain_fanout domain=exfil.example: 9 unique names under one parent domain (threshold 8) examples=a1b2c3d4e5f6a7b8c9d0e1f2g3h4i5j6k7l8.exfil.example, exfil00a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example, exfil01a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example
  [MEDIUM] 10.0.0.5 high_entropy_label: long labels reach entropy 3.50 bits per character examples=exfil00a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example, exfil01a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example, exfil02a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example
  [MEDIUM] 10.0.0.5 long_label: queries contain a label of at least 40 characters examples=exfil00a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example, exfil01a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example, exfil02a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6.exfil.example
  [MEDIUM] 10.0.0.5 risky_qtype: TXT, NULL, or ANY queries are often used for DNS tunneling
Clients:
  10.0.0.5: queries=9 unique=9 max_label=55 max_entropy=4.39 risky=TXT=1 flagged=yes
  10.0.0.6: queries=1 unique=1 max_label=7 max_entropy=0.0 risky=none flagged=no
```

With `--json`, the report contains `summary`, `thresholds`, `findings`,
`clients`, and `errors`. Each finding has `client`, `rule`, `severity`,
`count`, `examples`, `message`, and `domain` or `qtypes` when relevant.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=dns_exfil_triage --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- Detection is heuristic and offline. Long labels, high entropy, and TXT
  queries also occur in legitimate services such as tracking, antivirus,
  CDNs, and DNS-based authentication. Treat findings as leads, not proof.
- Parent domains are taken from the last two labels. Public suffixes such as
  `co.uk` or `com.au` are not modeled, so fan-out can be grouped under a
  suffix instead of a true registrable domain.
- Entropy is calculated per label, not for the whole query. Encoded data split
  across many short labels can be missed.
- Only the four documented log formats are parsed. Other DNS server formats,
  pcap files, and binary logs are not supported.
- Client identity is taken from the log line. NAT, shared resolvers, and
  missing client fields can merge or hide the real source.
- Thresholds are global; there is no per-client allowlist, baseline, or
  time-window analysis. High-volume counts cover the whole input file.
- Duplicate query names are counted in `queries` and `high_volume` but are
  deduplicated for fan-out and unique-name metrics.
- The tool does not inspect DNS answers, payloads, or response sizes.

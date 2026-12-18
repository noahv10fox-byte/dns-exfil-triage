"""Heuristic detection of DNS tunneling and exfiltration patterns."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from dns_exfil_triage.parser import DnsQuery

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
RISKY_QTYPES = {"TXT", "NULL", "ANY"}
TRANSFER_QTYPES = {"AXFR", "IXFR"}
SUSPICIOUS_TLDS = {
    "cf",
    "click",
    "cc",
    "gq",
    "ml",
    "pw",
    "su",
    "tk",
    "top",
    "ws",
    "xyz",
    "zip",
}


@dataclass(frozen=True)
class Thresholds:
    """Tunable thresholds for anomaly checks."""

    max_label_length: int = 40
    max_qname_length: int = 80
    min_entropy: float = 3.5
    min_entropy_label_length: int = 16
    unique_subdomains: int = 8
    max_queries: int = 50
    max_domains: int = 25
    max_label_depth: int = 5
    max_risky_queries: int = 10


_ENCODED_LABEL_RE = re.compile(r"^[a-z0-9+/=_-]+$")


def label_entropy(label: str) -> float:
    """Return Shannon entropy in bits per character for one label."""

    if not label:
        return 0.0
    counts = Counter(label)
    length = len(label)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def base_domain(qname: str) -> str:
    """Return a naive parent domain from the last two labels."""

    labels = [label for label in qname.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[-2:])


def _query_signal(qname: str, thresholds: Thresholds) -> tuple[bool, bool, float, int]:
    labels = [label for label in qname.split(".") if label]
    max_entropy = 0.0
    for label in labels:
        if len(label) >= thresholds.min_entropy_label_length:
            max_entropy = max(max_entropy, label_entropy(label))
    max_label = max((len(label) for label in labels), default=0)
    return (
        max_label >= thresholds.max_label_length,
        max_entropy >= thresholds.min_entropy,
        max_entropy,
        max_label,
    )


def analyze(queries: list[DnsQuery], thresholds: Thresholds | None = None) -> dict[str, Any]:
    """Analyze parsed queries and build a JSON-ready report."""

    config = thresholds or Thresholds()
    client_queries: dict[str, int] = Counter()
    client_unique: dict[str, set[str]] = defaultdict(set)
    client_risky: dict[str, Counter[str]] = defaultdict(Counter)
    client_max_label: dict[str, int] = defaultdict(int)
    client_max_entropy: dict[str, float] = defaultdict(float)
    fanout: dict[tuple[str, str], set[str]] = defaultdict(set)
    findings: list[dict[str, Any]] = []

    long_label: dict[str, list[str]] = defaultdict(list)
    long_qname: dict[str, list[str]] = defaultdict(list)
    high_entropy: dict[str, list[str]] = defaultdict(list)
    encoded_labels: dict[str, list[str]] = defaultdict(list)
    transfers: dict[str, list[str]] = defaultdict(list)
    deep_names: dict[str, list[str]] = defaultdict(list)
    suspicious_tlds: dict[str, list[str]] = defaultdict(list)
    client_domains: dict[str, set[str]] = defaultdict(set)

    for query in queries:
        client = query.client
        client_queries[client] += 1
        client_unique[client].add(query.qname)
        client_domains[client].add(base_domain(query.qname))
        if query.qtype in RISKY_QTYPES:
            client_risky[client][query.qtype] += 1
        fanout[(client, base_domain(query.qname))].add(query.qname)
        if query.qtype in TRANSFER_QTYPES and query.qname not in transfers[client]:
            transfers[client].append(query.qname)
        labels = [label for label in query.qname.split(".") if label]
        for label in labels:
            if (
                12 <= len(label) < config.max_label_length
                and _ENCODED_LABEL_RE.match(label)
                and any(char.isdigit() for char in label)
                and any(char.isalpha() for char in label)
                and label_entropy(label) >= 3.0
                and query.qname not in encoded_labels[client]
            ):
                encoded_labels[client].append(query.qname)
                break
        if len(labels) > config.max_label_depth and query.qname not in deep_names[client]:
            deep_names[client].append(query.qname)
        if labels and labels[-1] in SUSPICIOUS_TLDS and query.qname not in suspicious_tlds[client]:
            suspicious_tlds[client].append(query.qname)

        is_long_label, is_entropy, entropy, max_label = _query_signal(query.qname, config)
        client_max_label[client] = max(client_max_label[client], max_label)
        client_max_entropy[client] = max(client_max_entropy[client], entropy)
        if is_long_label and query.qname not in long_label[client]:
            long_label[client].append(query.qname)
        if len(query.qname) >= config.max_qname_length and query.qname not in long_qname[client]:
            long_qname[client].append(query.qname)
        if is_entropy and query.qname not in high_entropy[client]:
            high_entropy[client].append(query.qname)

    for client, examples in long_label.items():
        findings.append(
            {
                "client": client,
                "rule": "long_label",
                "severity": "medium",
                "count": len(examples),
                "examples": examples[:3],
                "message": (
                    f"queries contain a label of at least {config.max_label_length} characters"
                ),
            }
        )
    for client, examples in long_qname.items():
        findings.append(
            {
                "client": client,
                "rule": "long_qname",
                "severity": "medium",
                "count": len(examples),
                "examples": examples[:3],
                "message": f"queries reach at least {config.max_qname_length} characters",
            }
        )
    for client, examples in high_entropy.items():
        findings.append(
            {
                "client": client,
                "rule": "high_entropy_label",
                "severity": "medium",
                "count": len(examples),
                "examples": examples[:3],
                "message": (
                    f"long labels reach entropy {config.min_entropy:.2f} bits per character"
                ),
            }
        )
    for client, counts in client_risky.items():
        if counts:
            findings.append(
                {
                    "client": client,
                    "rule": "risky_qtype",
                    "severity": "medium",
                    "count": sum(counts.values()),
                    "qtypes": dict(sorted(counts.items())),
                    "examples": [],
                    "message": "TXT, NULL, or ANY queries are often used for DNS tunneling",
                }
            )
    for client, examples in transfers.items():
        findings.append(
            {
                "client": client,
                "rule": "zone_transfer_attempt",
                "severity": "high",
                "count": len(examples),
                "examples": examples[:3],
                "message": "AXFR or IXFR zone transfer query observed",
            }
        )
    for client, examples in deep_names.items():
        findings.append(
            {
                "client": client,
                "rule": "nested_label_depth",
                "severity": "low",
                "count": len(examples),
                "examples": examples[:3],
                "message": (f"queries have more than {config.max_label_depth} labels"),
            }
        )
    for client, examples in suspicious_tlds.items():
        findings.append(
            {
                "client": client,
                "rule": "suspicious_tld",
                "severity": "medium",
                "count": len(examples),
                "examples": examples[:3],
                "message": "queries use a top-level domain common in abuse campaigns",
            }
        )
    for client, examples in encoded_labels.items():
        findings.append(
            {
                "client": client,
                "rule": "encoded_subdomain",
                "severity": "medium",
                "count": len(examples),
                "examples": examples[:3],
                "message": "queries use encoded-looking labels typical of DNS tunnels",
            }
        )
    for client, counts in client_risky.items():
        total = sum(counts.values())
        if total >= config.max_risky_queries:
            findings.append(
                {
                    "client": client,
                    "rule": "risky_qtype_burst",
                    "severity": "high",
                    "count": total,
                    "examples": [],
                    "message": (
                        f"{total} TXT/NULL/ANY queries from one client "
                        f"(threshold {config.max_risky_queries})"
                    ),
                }
            )
    for (client, domain), names in fanout.items():
        if len(names) >= config.unique_subdomains:
            findings.append(
                {
                    "client": client,
                    "rule": "domain_fanout",
                    "severity": "high",
                    "domain": domain,
                    "count": len(names),
                    "examples": sorted(names)[:3],
                    "message": (
                        f"{len(names)} unique names under one parent domain "
                        f"(threshold {config.unique_subdomains})"
                    ),
                }
            )
    for client, domains in client_domains.items():
        if len(domains) >= config.max_domains:
            findings.append(
                {
                    "client": client,
                    "rule": "base_domain_fanout",
                    "severity": "high",
                    "count": len(domains),
                    "examples": sorted(domains)[:3],
                    "message": (
                        f"{len(domains)} distinct parent domains from one client "
                        f"(threshold {config.max_domains})"
                    ),
                }
            )
    for client, count in client_queries.items():
        if count >= config.max_queries:
            findings.append(
                {
                    "client": client,
                    "rule": "high_volume",
                    "severity": "medium",
                    "count": count,
                    "examples": [],
                    "message": f"{count} queries from one client (threshold {config.max_queries})",
                }
            )

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK[item["severity"]],
            item["client"],
            item["rule"],
            item.get("domain", ""),
        )
    )
    flagged_clients = sorted({item["client"] for item in findings})
    clients = [
        {
            "client": client,
            "queries": count,
            "unique_qnames": len(client_unique[client]),
            "risky_qtypes": dict(sorted(client_risky[client].items())),
            "max_label_length": client_max_label[client],
            "max_entropy": round(client_max_entropy[client], 2),
            "flagged": client in flagged_clients,
        }
        for client, count in sorted(client_queries.items(), key=lambda pair: (-pair[1], pair[0]))
    ]
    return {
        "summary": {
            "files_scanned": 0,
            "queries": len(queries),
            "malformed_lines": 0,
            "clients": len(client_queries),
            "flagged_clients": len(flagged_clients),
            "findings": len(findings),
        },
        "thresholds": {
            "max_label_length": config.max_label_length,
            "max_qname_length": config.max_qname_length,
            "min_entropy": config.min_entropy,
            "min_entropy_label_length": config.min_entropy_label_length,
            "unique_subdomains": config.unique_subdomains,
            "max_queries": config.max_queries,
            "max_domains": config.max_domains,
            "max_label_depth": config.max_label_depth,
            "max_risky_queries": config.max_risky_queries,
        },
        "findings": findings,
        "clients": clients,
    }

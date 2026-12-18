"""Command line interface for dns-exfil-triage."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dns_exfil_triage import __version__
from dns_exfil_triage.analyzer import SEVERITY_RANK, Thresholds, analyze
from dns_exfil_triage.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from dns_exfil_triage.parser import ParsedDnsLog, merge, parse_text, parse_zeek

PROG = "dns-exfil-triage"


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("value must be at least 1")
    return number


def _entropy(value: str) -> float:
    number = float(value)
    if not 0.0 <= number <= 8.0:
        raise argparse.ArgumentTypeError("entropy must be between 0 and 8")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Triage DNS query logs for exfiltration and tunneling patterns.",
    )
    parser.add_argument("files", nargs="+", help="DNS query log files to analyze.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "text", "zeek"),
        default="auto",
        help="Input format: BIND/dnsmasq/unbound/json lines or Zeek dns.log (default: auto).",
    )
    parser.add_argument(
        "--max-label-length",
        type=_positive_int,
        default=40,
        help="Label length that triggers long_label (default: 40).",
    )
    parser.add_argument(
        "--min-entropy",
        type=_entropy,
        default=3.5,
        help="Entropy threshold for long labels (default: 3.5).",
    )
    parser.add_argument(
        "--unique-subdomains",
        type=_positive_int,
        default=8,
        help="Unique names under one parent domain that trigger fan-out (default: 8).",
    )
    parser.add_argument(
        "--max-queries",
        type=_positive_int,
        default=50,
        help="Queries per client that trigger high_volume (default: 50).",
    )
    parser.add_argument(
        "--max-domains",
        type=_positive_int,
        default=25,
        help="Distinct parent domains per client that trigger base_domain_fanout (default: 25).",
    )
    parser.add_argument(
        "--max-label-depth",
        type=_positive_int,
        default=5,
        help="Label count above which nested_label_depth is reported (default: 5).",
    )
    parser.add_argument(
        "--max-risky-queries",
        type=_positive_int,
        default=10,
        help="TXT/NULL/ANY queries per client that trigger risky_qtype_burst (default: 10).",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['queries']} quer(ies), "
        f"{summary['malformed_lines']} malformed line(s), {summary['clients']} client(s), "
        f"{summary['flagged_clients']} flagged."
    ]
    if not result["findings"]:
        lines.append("No suspicious DNS query patterns found.")
    else:
        lines.append(f"Findings ({len(result['findings'])}):")
        for item in result["findings"]:
            subject = f" domain={item['domain']}" if "domain" in item else ""
            examples = ""
            if item.get("examples"):
                examples = f" examples={', '.join(item['examples'])}"
            lines.append(
                f"  [{item['severity'].upper()}] {item['client']} {item['rule']}"
                f"{subject}: {item['message']}{examples}"
            )
    if result["clients"]:
        lines.append("Clients:")
        for client in result["clients"]:
            risky = ",".join(f"{key}={value}" for key, value in client["risky_qtypes"].items())
            risky_text = risky or "none"
            lines.append(
                f"  {client['client']}: queries={client['queries']} "
                f"unique={client['unique_qnames']} max_label={client['max_label_length']} "
                f"max_entropy={client['max_entropy']} risky={risky_text} "
                f"flagged={'yes' if client['flagged'] else 'no'}"
            )
    return "\n".join(lines)


def _looks_like_zeek(text: str) -> bool:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        return line.startswith(("#separator", "#fields", "#types", "#path", "#open"))
    return False


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedDnsLog()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_zeek = args.input_format == "zeek" or (
            args.input_format == "auto" and _looks_like_zeek(text)
        )
        merge(
            parsed,
            parse_zeek(text, source=raw_path) if use_zeek else parse_text(text, source=raw_path),
        )
    thresholds = Thresholds(
        max_label_length=args.max_label_length,
        min_entropy=args.min_entropy,
        unique_subdomains=args.unique_subdomains,
        max_queries=args.max_queries,
        max_domains=args.max_domains,
        max_label_depth=args.max_label_depth,
        max_risky_queries=args.max_risky_queries,
    )
    result = analyze(parsed.queries, thresholds)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    threshold = SEVERITY_RANK[min_severity]
    result["findings"] = [
        item for item in result["findings"] if SEVERITY_RANK[item["severity"]] <= threshold
    ]
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )

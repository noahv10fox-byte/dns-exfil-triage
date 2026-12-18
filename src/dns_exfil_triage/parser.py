"""Parse common DNS query log formats into normalized queries."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

_BIND_RE = re.compile(
    r"client\s+(?:@\S+\s+)?(?P<client>[^\s#]+)#\d+\s+\([^)]*\):\s+query:\s+"
    r"(?P<qname>\S+)\s+(?:IN\s+)?(?P<qtype>[A-Za-z0-9]+)"
)
_DNSMASQ_RE = re.compile(
    r"query\[(?P<qtype>[A-Za-z0-9]+)\]\s+(?P<qname>\S+)\s+from\s+(?P<client>\S+)"
)
_UNBOUND_RE = re.compile(r"query:\s+(?P<client>\S+)\s+(?P<qname>\S+)\s+(?P<qtype>[A-Za-z0-9]+)\b")


@dataclass(frozen=True)
class DnsQuery:
    """One normalized DNS query."""

    source: str
    line: int
    client: str
    qname: str
    qtype: str
    timestamp: str | None = None


@dataclass
class ParsedDnsLog:
    """Queries and malformed line numbers from one or more files."""

    queries: list[DnsQuery] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _normalize_qname(value: str) -> str:
    return value.strip().strip('"').rstrip(".").lower()


def _first_text(mapping: dict[str, object], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, (str, int, float)):
            text = str(value).strip()
            if text:
                return text
    return None


def _parse_json_line(line: str, source: str, number: int) -> DnsQuery | None:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    nested: dict[str, object] = {}
    for wrapper in ("query", "dns", "dns_question", "request"):
        candidate = payload.get(wrapper)
        if isinstance(candidate, dict):
            nested = candidate
            break
    merged = {**payload, **nested}
    client = _first_text(
        merged, ("client", "src_ip", "src_ip_addr", "client_ip", "srcaddr", "src", "source")
    )
    if client is None and isinstance(payload.get("id"), dict):
        inner = payload["id"]
        assert isinstance(inner, dict)
        client = _first_text(inner, ("orig_h", "host"))
    qname = _first_text(merged, ("qname", "query", "query_name", "q_name", "domain", "name"))
    if qname is None:
        return None
    raw_qtype = _first_text(merged, ("qtype", "query_type", "type", "record_type")) or "A"
    qtype = ZEEK_QTYPES.get(raw_qtype, raw_qtype) if raw_qtype.isdigit() else raw_qtype
    timestamp = _first_text(merged, ("timestamp", "ts", "time", "time_unix_nano"))
    return DnsQuery(
        source=source,
        line=number,
        client=client or "unknown",
        qname=_normalize_qname(qname),
        qtype=qtype.upper(),
        timestamp=timestamp,
    )


def parse_line(line: str, source: str, number: int) -> DnsQuery | None:
    """Parse one line. Return None when it is blank or malformed."""

    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        parsed_json = _parse_json_line(stripped, source, number)
        if parsed_json is not None and parsed_json.qname:
            return parsed_json
        return None
    for pattern in (_BIND_RE, _DNSMASQ_RE, _UNBOUND_RE):
        match = pattern.search(stripped)
        if match is not None:
            qname = _normalize_qname(match.group("qname"))
            if not qname:
                return None
            return DnsQuery(
                source=source,
                line=number,
                client=match.group("client"),
                qname=qname,
                qtype=match.group("qtype").upper(),
            )
    return None


def parse_text(text: str, source: str = "<stdin>") -> ParsedDnsLog:
    """Parse a whole log file, keeping malformed line numbers."""

    parsed = ParsedDnsLog()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        query = parse_line(line, source, number)
        if query is None:
            parsed.malformed_lines.append((source, number, line.strip()))
        else:
            parsed.queries.append(query)
    return parsed


ZEEK_QTYPES = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "6": "SOA",
    "12": "PTR",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "251": "IXFR",
    "252": "AXFR",
    "255": "ANY",
}


def parse_zeek(text: str, source: str = "<stdin>") -> ParsedDnsLog:
    """Parse Zeek dns.log TSV output with #fields headers."""

    parsed = ParsedDnsLog()
    separator = "\t"
    fields: list[str] = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r")
        if not line:
            continue
        if line.startswith("#separator"):
            value = line[len("#separator") :].strip()
            if value in {"\\x09", "\\t"}:
                separator = "\t"
            elif value:
                separator = value
            continue
        if line.startswith("#fields"):
            rest = line[len("#fields") :].strip(" \t")
            fields = (
                [part.strip() for part in rest.split(separator)]
                if separator in rest
                else rest.split()
            )
            continue
        if line.startswith("#"):
            continue
        if not fields:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        columns = line.split(separator)
        if len(columns) != len(fields):
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        record = dict(zip(fields, columns, strict=True))
        qname = _normalize_qname(record.get("query", ""))
        client = (
            record.get("id.orig_h") or record.get("client") or record.get("src_ip") or "unknown"
        ).strip()
        if not qname or qname == "-":
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        raw_qtype = (record.get("qtype_name") or record.get("qtype") or "A").strip().upper()
        qtype = ZEEK_QTYPES.get(raw_qtype, raw_qtype) or "A"
        timestamp = record.get("ts") or None
        parsed.queries.append(
            DnsQuery(
                source=source,
                line=number,
                client=client or "unknown",
                qname=qname,
                qtype=qtype,
                timestamp=timestamp,
            )
        )
    return parsed


def merge(parsed: ParsedDnsLog, other: ParsedDnsLog) -> None:
    parsed.queries.extend(other.queries)
    parsed.malformed_lines.extend(other.malformed_lines)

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
    client = _first_text(payload, ("client", "src_ip", "src", "source"))
    if client is None and isinstance(payload.get("id"), dict):
        inner = payload["id"]
        assert isinstance(inner, dict)
        client = _first_text(inner, ("orig_h", "host"))
    qname = _first_text(payload, ("qname", "query", "domain", "name"))
    if qname is None:
        return None
    qtype = _first_text(payload, ("qtype", "type", "record_type")) or "A"
    timestamp = _first_text(payload, ("timestamp", "ts", "time"))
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


def merge(parsed: ParsedDnsLog, other: ParsedDnsLog) -> None:
    parsed.queries.extend(other.queries)
    parsed.malformed_lines.extend(other.malformed_lines)

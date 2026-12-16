from dns_exfil_triage.parser import ParsedDnsLog, merge, parse_line, parse_text


def test_parse_supported_text_formats() -> None:
    text = "\n".join(
        [
            "dnsmasq[42]: query[A] a1b2c3.exfil.example from 10.0.0.5",
            "info: query: 10.0.0.6 tunnel.example. TXT IN",
            "16-Dec-2026 23:00:01.123 client @0x7f 10.0.0.7#53001 "
            "(beacon.example): query: beacon.example IN AAAA +E(0) (10.0.0.1)",
            "client 10.0.0.8#5353 (x.example): query: x.example IN MX",
            "",
            "not a dns line",
        ]
    )
    parsed = parse_text(text, source="dns.log")
    assert len(parsed.queries) == 4
    first, second, third, fourth = parsed.queries
    assert (first.client, first.qname, first.qtype) == ("10.0.0.5", "a1b2c3.exfil.example", "A")
    assert (second.client, second.qname, second.qtype) == ("10.0.0.6", "tunnel.example", "TXT")
    assert third.client == "10.0.0.7"
    assert third.qtype == "AAAA"
    assert fourth.client == "10.0.0.8"
    assert fourth.qtype == "MX"
    assert parsed.malformed_lines == [("dns.log", 6, "not a dns line")]


def test_parse_json_lines_and_nested_id() -> None:
    text = "\n".join(
        [
            '{"client": "10.0.0.5", "qname": "Exfil.Example.", "qtype": "txt", "timestamp": 123}',
            '{"src_ip": "10.0.0.6", "query": "tunnel.example", "type": "NULL"}',
            '{"id": {"orig_h": "10.0.0.7"}, "name": "z.example", "ts": 1.5}',
            '{"client": "10.0.0.8", "query": "a.example"}',
            '{"client": "10.0.0.9"}',
            '["not", "an", "object"]',
            "{broken json",
        ]
    )
    parsed = parse_text(text, source="queries.jsonl")
    assert len(parsed.queries) == 4
    assert parsed.queries[0].qname == "exfil.example"
    assert parsed.queries[0].qtype == "TXT"
    assert parsed.queries[0].timestamp == "123"
    assert parsed.queries[1].client == "10.0.0.6"
    assert parsed.queries[2].client == "10.0.0.7"
    assert parsed.queries[2].qtype == "A"
    assert parsed.queries[3].client == "10.0.0.8"
    assert len(parsed.malformed_lines) == 3


def test_parse_line_unknown_or_empty_and_merge() -> None:
    assert parse_line("", "x", 1) is None
    assert parse_line("hello world", "x", 2) is None
    target = ParsedDnsLog()
    merge(target, parse_text("query[A] a.example from 10.0.0.1\n", source="a"))
    merge(target, parse_text("garbage\n", source="b"))
    assert len(target.queries) == 1
    assert target.malformed_lines[0][0] == "b"

import json
from pathlib import Path
from typing import Any

from dns_exfil_triage.analyzer import Thresholds, analyze
from dns_exfil_triage.cli import main
from dns_exfil_triage.parser import DnsQuery, parse_line, parse_text


def test_nested_json_and_numeric_qtype_parsing() -> None:
    line = json.dumps(
        {
            "query": {
                "query_name": "abc123def456.example.com",
                "query_type": "16",
                "srcaddr": "10.0.0.9",
            },
            "timestamp": "2026-12-18T00:00:00Z",
        }
    )
    parsed = parse_line(line, "resolver.jsonl", 4)
    assert parsed is not None
    assert parsed.client == "10.0.0.9"
    assert parsed.qname == "abc123def456.example.com"
    assert parsed.qtype == "TXT"
    assert parsed.timestamp == "2026-12-18T00:00:00Z"
    dns_wrapper = parse_line(
        json.dumps({"dns": {"q_name": "a.example.org", "type": "aaaa"}, "source": "1.1.1.1"}),
        "s",
        1,
    )
    assert dns_wrapper is not None and dns_wrapper.qtype == "AAAA"
    assert parse_line(json.dumps({"query": {"other": 1}}), "s", 2) is None
    dlq = parse_text(
        "Dec 18 00:00:01 host dnsmasq[1]: query[TXT] abc.example.com from 10.0.0.5\n",
        source="syslog",
    )
    assert dlq.queries[0].client == "10.0.0.5"
    assert dlq.queries[0].qtype == "TXT"


def test_encoded_subdomain_and_risky_qtype_burst() -> None:
    queries = [
        DnsQuery("s", index, "10.0.0.8", "a1b2c3d4e5f6g7h8.tunnel.example.com", "TXT")
        for index in range(1, 4)
    ]
    queries.append(DnsQuery("s", 5, "10.0.0.8", "plain.example.com", "A"))
    result = analyze(queries, Thresholds(max_risky_queries=2, unique_subdomains=100))
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["encoded_subdomain"]["severity"] == "medium"
    assert rules["risky_qtype_burst"]["severity"] == "high"
    assert rules["risky_qtype_burst"]["count"] == 3
    assert result["thresholds"]["max_risky_queries"] == 2
    clean = analyze([DnsQuery("s", 1, "10.0.0.2", "abc123def456.example.com", "TXT")])
    assert "encoded_subdomain" in {item["rule"] for item in clean["findings"]}
    short = analyze([DnsQuery("s", 1, "10.0.0.2", "abc.example.com", "A")])
    assert "encoded_subdomain" not in {item["rule"] for item in short["findings"]}


def test_cli_config_and_risky_threshold(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "dns.jsonl"
    lines = [
        json.dumps(
            {"client": "10.0.0.9", "qname": f"a1b2c3d4e5f6g7h8{index}.example.com", "qtype": "TXT"}
        )
        for index in range(3)
    ]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert main([str(log), "--json", "--max-risky-queries", "2"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["queries"] == 3
    assert any(item["rule"] == "risky_qtype_burst" for item in payload["findings"])

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "ignore": ["risky_qtype*", "risky_qtype_burst"],
                "fail_on": "high",
                "correlate": True,
                "min_severity": "medium",
            }
        ),
        encoding="utf-8",
    )
    assert main([str(log), "--config", str(config), "--json"]) == 1
    configured = json.loads(capsys.readouterr().out)
    assert any(item["rule"] == "correlated_entity" for item in configured["findings"])

    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(log), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err

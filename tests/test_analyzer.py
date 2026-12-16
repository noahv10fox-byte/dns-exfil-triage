import math

from dns_exfil_triage.analyzer import Thresholds, analyze, base_domain, label_entropy
from dns_exfil_triage.parser import DnsQuery


def query(client: str, qname: str, qtype: str = "A", line: int = 1) -> DnsQuery:
    return DnsQuery(source="test", line=line, client=client, qname=qname, qtype=qtype)


def test_entropy_and_base_domain_helpers() -> None:
    assert label_entropy("") == 0.0
    assert label_entropy("aaaa") == 0.0
    assert math.isclose(label_entropy("abcd"), 2.0)
    assert base_domain("single") == "single"
    assert base_domain("example.com") == "example.com"
    assert base_domain("a.b.exfil.example") == "exfil.example"


def test_detects_fanout_long_entropy_risky_qtypes_and_volume() -> None:
    encoded = "a1b2c3d4e5f6a7b8c9d0e1f2g3h4i5j6k7l8m9n0"
    queries = [
        query("10.0.0.5", f"{encoded}{index}.exfil.example", "TXT", index) for index in range(4)
    ]
    queries.append(query("10.0.0.5", "short.example", "A"))
    queries.append(query("10.0.0.6", "www.example.com", "A"))
    thresholds = Thresholds(
        max_label_length=20,
        max_qname_length=50,
        min_entropy=3.5,
        unique_subdomains=4,
        max_queries=5,
    )
    result = analyze(queries, thresholds)
    rules = {(item["client"], item["rule"]) for item in result["findings"]}
    assert ("10.0.0.5", "long_label") in rules
    assert ("10.0.0.5", "long_qname") in rules
    assert ("10.0.0.5", "high_entropy_label") in rules
    assert ("10.0.0.5", "risky_qtype") in rules
    assert ("10.0.0.5", "domain_fanout") in rules
    assert ("10.0.0.5", "high_volume") in rules
    assert all(client["client"] == "10.0.0.5" for client in result["clients"] if client["flagged"])
    assert result["summary"]["flagged_clients"] == 1
    assert result["summary"]["queries"] == 6
    assert result["findings"][0]["severity"] == "high"
    fanout = [item for item in result["findings"] if item["rule"] == "domain_fanout"][0]
    assert fanout["domain"] == "exfil.example"
    assert fanout["count"] == 4
    assert len(fanout["examples"]) == 3


def test_clean_queries_produce_no_findings() -> None:
    queries = [
        query("10.0.0.6", "www.example.com", "A"),
        query("10.0.0.6", "www.example.com", "A"),
        query("10.0.0.6", "mail.example.com", "AAAA"),
    ]
    result = analyze(queries)
    assert result["findings"] == []
    assert result["summary"]["flagged_clients"] == 0
    assert result["clients"][0]["flagged"] is False
    assert result["clients"][0]["max_entropy"] == 0.0


def test_thresholds_change_results() -> None:
    queries = [query("10.0.0.9", "aaaaaaaaaaaaaaaa.example.com", "A")]
    default = analyze(queries)
    assert default["findings"] == []
    strict = analyze(queries, Thresholds(max_label_length=10, min_entropy=0.0))
    rules = [item["rule"] for item in strict["findings"]]
    assert "long_label" in rules
    assert "high_entropy_label" in rules

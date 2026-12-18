import json
from pathlib import Path
from typing import Any

from dns_exfil_triage.analyzer import Thresholds, analyze
from dns_exfil_triage.cli import main
from dns_exfil_triage.parser import DnsQuery, parse_text, parse_zeek

ZEEK = """#separator \\x09
#fields\tts\tid.orig_h\tid.orig_p\tquery\tqtype_name
1700000000.1\t10.0.0.5\t12345\texfil.example.com\tTXT
1700000001.2\t10.0.0.5\t12345\tVeryLongLabelThatIsDefinitelyNotNormalQWERTYUIOP.example.org\tA
bad row
1700000002.3\t10.0.0.6\t12345\t-\tA
"""


def test_parse_zeek_and_numeric_qtype() -> None:
    parsed = parse_zeek(ZEEK, source="dns.log")
    assert [(q.client, q.qname, q.qtype) for q in parsed.queries] == [
        ("10.0.0.5", "exfil.example.com", "TXT"),
        ("10.0.0.5", "verylonglabelthatisdefinitelynotnormalqwertyuiop.example.org", "A"),
    ]
    assert [item[1] for item in parsed.malformed_lines] == [5, 6]
    numeric = parse_zeek("#fields\tts\tid.orig_h\tquery\tqtype\n1\th\taxfr.example.com\t252\n", "z")
    assert numeric.queries[0].qtype == "AXFR"
    blank = parse_zeek("#fields ts query\n", "z")
    assert blank.queries == []
    spaces = parse_zeek("#fields\tts\tclient\tquery\tqtype\n1\th\ta.example.com\tTXT\n", "z")
    assert spaces.queries[0].qtype == "TXT"


def test_new_detection_rules_and_thresholds() -> None:
    queries = [
        DnsQuery("f", 1, "c1", "axfr.example.com", "AXFR"),
        DnsQuery("f", 2, "c1", "ixfr.example.com", "IXFR"),
        DnsQuery("f", 3, "c1", "a.b.c.d.e.f.evil.tk", "A"),
        DnsQuery("f", 4, "c1", "payload.xyz", "TXT"),
        DnsQuery("f", 5, "c2", "one.example.com", "A"),
        DnsQuery("f", 6, "c2", "two.example.org", "A"),
        DnsQuery("f", 7, "c2", "three.example.net", "A"),
    ]
    config = Thresholds(max_domains=3, max_label_depth=5)
    result = analyze(queries, config)
    rules = {item["rule"] for item in result["findings"]}
    assert {"zone_transfer_attempt", "nested_label_depth", "suspicious_tld"} <= rules
    assert "base_domain_fanout" in rules
    examples = {
        item["rule"]: item["examples"]
        for item in result["findings"]
        if item["rule"] in {"suspicious_tld", "zone_transfer_attempt"}
    }
    assert "payload.xyz" in examples["suspicious_tld"]
    assert "axfr.example.com" in examples["zone_transfer_attempt"]
    assert result["thresholds"]["max_domains"] == 3
    assert result["thresholds"]["max_label_depth"] == 5
    clean = analyze([DnsQuery("f", 1, "c", "www.example.com", "A")])
    assert clean["findings"] == []
    assert analyze([])["findings"] == []


def test_cli_zeek_and_gate_flags(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "dns.log"
    log.write_text(ZEEK + "1700000003.4\t10.0.0.7\t1\tdata.tk\tA\n", encoding="utf-8")
    assert main([str(log), "--json", "--max-domains", "1", "--max-label-depth", "3"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["queries"] == 3
    assert payload["summary"]["malformed_lines"] == 2

    assert (
        main(
            [
                str(log),
                "--format",
                "sarif",
                "--input-format",
                "zeek",
                "--max-domains",
                "1",
                "--max-label-depth",
                "3",
            ]
        )
        == 0
    )
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == payload["summary"]["findings"]

    baseline = tmp_path / "baseline.json"
    assert main([str(log), "--write-baseline", str(baseline), "--input-format", "zeek"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                str(log),
                "--baseline",
                str(baseline),
                "--fail-on",
                "any",
                "--json",
                "--input-format",
                "zeek",
            ]
        )
        == 0
    )
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == 4

    assert (
        main([str(log), "--ignore", "suspicious_tld,long_*", "--input-format", "zeek", "--json"])
        == 0
    )
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] >= 1
    assert main([str(log), "--input-format", "zeek", "--fail-on", "medium"]) == 1
    capsys.readouterr()
    assert main([str(log), "--input-format", "zeek", "--fail-on", "none"]) == 0
    capsys.readouterr()


def test_cli_text_plain_and_missing(tmp_path: Path, capsys: Any) -> None:
    plain = tmp_path / "plain.log"
    plain.write_text(
        "client 10.0.0.1#53 (example.com): query: www.example.com IN A\n", encoding="utf-8"
    )
    assert main([str(plain)]) == 0
    text = capsys.readouterr().out
    assert "No suspicious DNS query patterns found." in text
    assert "Clients:" in text
    assert main([str(tmp_path / "none.log"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err


def test_parse_text_malformed_and_merge_smoke() -> None:
    parsed = parse_text("not a dns line\n", source="x")
    assert parsed.queries == []
    assert len(parsed.malformed_lines) == 1
    parsed = parse_zeek("\n#unknown\n#fields\n", source="y")
    assert parsed.queries == []

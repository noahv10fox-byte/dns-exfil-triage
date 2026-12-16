import json
from pathlib import Path
from typing import Any

from dns_exfil_triage import __version__
from dns_exfil_triage.cli import main, render_text

SAMPLE = "\n".join(
    [
        f"dnsmasq[42]: query[A] {index:02d}a1b2c3d4e5f6a7b8c9d0e1f2g3h4i5j6.exfil.example "
        "from 10.0.0.5"
        for index in range(8)
    ]
    + [
        "dnsmasq[42]: query[TXT] a1b2c3d4e5f6a7b8c9d0e1f2g3h4i5j6.exfil.example from 10.0.0.5",
        "dnsmasq[42]: query[A] www.example.com from 10.0.0.6",
        "bad line",
    ]
)


def test_cli_json_and_custom_thresholds(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "dns.log"
    log.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(log), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["queries"] == 10
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["summary"]["flagged_clients"] == 1
    assert payload["errors"] == []
    assert len(payload["clients"]) == 2

    assert main([str(log), "--json", "--unique-subdomains", "10", "--min-entropy", "4.9"]) == 0
    relaxed = json.loads(capsys.readouterr().out)
    assert all(item["rule"] != "domain_fanout" for item in relaxed["findings"])


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "dns.log"
    log.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(log)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 10 quer(ies), 1 malformed line(s), 2 client(s), 1 flagged." in text
    assert "[HIGH] 10.0.0.5 domain_fanout" in text
    assert "Clients:" in text
    assert "10.0.0.6: queries=1 unique=1" in text

    assert main([str(log), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_log_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.log"
    clean.write_text("query[A] www.example.com from 10.0.0.6\n", encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No suspicious DNS query patterns found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.log"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.log")


def test_cli_version_and_invalid_options(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    for args in (
        ["x", "--max-label-length", "0"],
        ["x", "--min-entropy", "9"],
    ):
        try:
            main([str(tmp_path / "x"), *args[1:]])
        except SystemExit as exc:
            assert exc.code == 2
    assert "value must be at least 1" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "queries": 0,
            "malformed_lines": 0,
            "clients": 0,
            "flagged_clients": 0,
            "findings": 0,
        },
        "findings": [],
        "clients": [],
    }
    assert "No suspicious DNS query patterns found." in render_text(result)

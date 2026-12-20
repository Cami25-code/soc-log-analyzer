from __future__ import annotations

import json

from soc_analyzer.cli import main


def test_generate_then_analyze_json(tmp_path, capsys):
    log = tmp_path / "auth.log"
    assert main(["generate-sample", "-o", str(log)]) == 0
    capsys.readouterr()
    assert main(["analyze", str(log), "--year", "2026", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["alerts"] == 7
    assert data["alerts"][0]["rule"] == "SUCCESS_AFTER_FAILURES"


def test_min_severity_filters(tmp_path, capsys):
    log = tmp_path / "auth.log"
    main(["generate-sample", "-o", str(log)])
    capsys.readouterr()
    main(["analyze", str(log), "--year", "2026", "--format", "json", "--min-severity", "high"])
    assert json.loads(capsys.readouterr().out)["summary"]["alerts"] == 4


def test_missing_file_returns_2(capsys):
    assert main(["analyze", "/nonexistent/auth.log"]) == 2
    assert "error" in capsys.readouterr().err


def test_no_command_returns_1(capsys):
    assert main([]) == 1

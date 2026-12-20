from __future__ import annotations

from soc_analyzer.detectors import analyze
from soc_analyzer.parser import parse_lines
from soc_analyzer.sample import generate_sample_log


def _alerts():
    result = parse_lines(generate_sample_log(), 2026)
    return result, analyze(result.events)


def test_sample_is_deterministic():
    assert generate_sample_log(seed=1) == generate_sample_log(seed=1)


def test_sample_fully_parsed():
    result, _ = _alerts()
    assert result.skipped_lines == 0


def test_sample_expected_alerts():
    _, alerts = _alerts()
    got = [(a.rule, a.severity.name, a.src_ip, a.count) for a in alerts]
    assert got == [
        ("SUCCESS_AFTER_FAILURES", "CRITICAL", "192.0.2.77", 8),
        ("SSH_BRUTE_FORCE", "HIGH", "203.0.113.45", 60),
        ("PORT_SCAN", "HIGH", "203.0.113.99", 60),
        ("USER_ENUMERATION", "HIGH", "198.51.100.23", 25),
        ("OFF_HOURS_LOGIN", "MEDIUM", "192.0.2.10", 1),
        ("SSH_BRUTE_FORCE", "MEDIUM", "192.0.2.77", 8),
        ("PRIVILEGE_ESCALATION_ATTEMPT", "MEDIUM", None, 4),
    ]


def test_normal_traffic_raises_nothing():
    _, alerts = _alerts()
    assert all(a.src_ip != "192.0.2.10" or a.rule == "OFF_HOURS_LOGIN" for a in alerts)

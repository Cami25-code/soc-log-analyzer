from __future__ import annotations

from datetime import datetime, timedelta

from soc_analyzer.detectors import Thresholds, analyze
from soc_analyzer.models import Event, EventType, Severity

T0 = datetime(2026, 12, 14, 12, 0, 0)


def ev(offset, type=EventType.SSH_FAILED_LOGIN, user="root", ip="203.0.113.1", base=T0):
    return Event(timestamp=base + timedelta(seconds=offset), host="h", service="sshd", type=type,
                 user=user, src_ip=ip, port=22, method="password", invalid_user=False, raw="")


def rules(alerts):
    return [a.rule for a in alerts]


def test_brute_force_threshold():
    assert "SSH_BRUTE_FORCE" not in rules(analyze([ev(i) for i in range(4)]))
    assert "SSH_BRUTE_FORCE" in rules(analyze([ev(i) for i in range(5)]))


def test_brute_force_window_edge():
    spread = [ev(i * 20) for i in range(5)]  # 0..80s : jamais 5 dans 60s
    assert "SSH_BRUTE_FORCE" not in rules(analyze(spread))


def test_brute_force_severities():
    high = analyze([ev(i * 0.5) for i in range(20)])
    crit = analyze([ev(i * 0.1) for i in range(100)])
    assert high[0].severity == Severity.HIGH
    assert crit[0].severity == Severity.CRITICAL


def test_two_separate_bursts_make_two_alerts():
    events = [ev(i) for i in range(6)] + [ev(3600 + i) for i in range(6)]
    assert rules(analyze(events)).count("SSH_BRUTE_FORCE") == 2


def test_different_ips_not_merged():
    events = [ev(i, ip="203.0.113.1") for i in range(3)] + [ev(i, ip="203.0.113.2") for i in range(3)]
    assert "SSH_BRUTE_FORCE" not in rules(analyze(events))


def test_enumeration_counts_distinct_users():
    events = [ev(i, user=f"u{i}") for i in range(5)]
    assert "USER_ENUMERATION" in rules(analyze(events))
    same = [ev(i * 70, user="root") for i in range(5)]
    assert "USER_ENUMERATION" not in rules(analyze(same))


def test_invalid_user_line_does_not_double_count_failures():
    events = []
    for i in range(3):
        events.append(ev(i, type=EventType.SSH_INVALID_USER, user=f"u{i}"))
        events.append(ev(i, user=f"u{i}"))
    assert "SSH_BRUTE_FORCE" not in rules(analyze(events))


def test_success_after_failures_critical():
    events = [ev(i * 5) for i in range(6)] + [ev(60, type=EventType.SSH_ACCEPTED)]
    alerts = analyze(events)
    assert alerts[0].rule == "SUCCESS_AFTER_FAILURES"
    assert alerts[0].severity == Severity.CRITICAL


def test_success_without_enough_failures_is_quiet():
    events = [ev(i) for i in range(2)] + [ev(10, type=EventType.SSH_ACCEPTED)]
    assert "SUCCESS_AFTER_FAILURES" not in rules(analyze(events))


def _login(hour, minute=0):
    return ev(0, type=EventType.SSH_ACCEPTED, user="bob", base=datetime(2026, 12, 14, hour, minute))


def test_off_hours_boundaries():
    assert "OFF_HOURS_LOGIN" in rules(analyze([_login(22)]))   # 22h inclus
    assert "OFF_HOURS_LOGIN" in rules(analyze([_login(5, 59)]))
    assert "OFF_HOURS_LOGIN" not in rules(analyze([_login(6)]))  # 6h exclu
    assert "OFF_HOURS_LOGIN" not in rules(analyze([_login(21, 59)]))


def test_privilege_escalation():
    events = [ev(i * 20, type=EventType.SUDO_AUTH_FAILURE, user="bob") for i in range(3)]
    alerts = analyze(events)
    assert rules(alerts) == ["PRIVILEGE_ESCALATION_ATTEMPT"]
    assert alerts[0].severity == Severity.MEDIUM
    many = [ev(i * 10, type=EventType.SUDO_AUTH_FAILURE, user="bob") for i in range(6)]
    assert analyze(many)[0].severity == Severity.HIGH


def test_custom_thresholds():
    t = Thresholds(brute_force_attempts=2)
    assert "SSH_BRUTE_FORCE" in rules(analyze([ev(0), ev(1)], t))


def test_output_sorted_by_severity_then_time():
    events = [ev(i) for i in range(5)] + [_login(3)]
    alerts = analyze(events)
    keys = [(-a.severity, a.first_seen) for a in alerts]
    assert keys == sorted(keys)


def test_unsorted_input_is_handled():
    events = [ev(i) for i in range(5)]
    assert "SSH_BRUTE_FORCE" in rules(analyze(list(reversed(events))))

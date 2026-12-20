from __future__ import annotations

from soc_analyzer.models import EventType
from soc_analyzer.parser import parse_line, parse_lines


def test_ssh_failed_password():
    e = parse_line("Dec 14 02:14:00 web01 sshd[1]: Failed password for root from 203.0.113.45 port 5000 ssh2", 2026)
    assert e.type == EventType.SSH_FAILED_LOGIN
    assert (e.user, e.src_ip, e.port, e.method) == ("root", "203.0.113.45", 5000, "password")
    assert e.timestamp.year == 2026


def test_ssh_failed_invalid_user():
    e = parse_line("Dec 14 02:14:00 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.45 port 5 ssh2", 2026)
    assert e.type == EventType.SSH_FAILED_LOGIN
    assert e.user == "admin" and e.invalid_user


def test_ssh_invalid_user_line():
    e = parse_line("Dec 14 02:14:00 web01 sshd[1]: Invalid user oracle from 198.51.100.23 port 99", 2026)
    assert e.type == EventType.SSH_INVALID_USER and e.user == "oracle"


def test_ssh_accepted():
    e = parse_line("Dec 14 03:12:09 web01 sshd[1]: Accepted publickey for bob from 192.0.2.10 port 22 ssh2: RSA SHA256:x", 2026)
    assert e.type == EventType.SSH_ACCEPTED and e.method == "publickey"


def test_sudo_pam_failure_uses_ruser():
    e = parse_line("Dec 14 15:20:00 web01 sudo[1]: pam_unix(sudo:auth): authentication failure; logname=bob uid=1001 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob", 2026)
    assert e.type == EventType.SUDO_AUTH_FAILURE and e.user == "bob"


def test_iso_timestamp():
    e = parse_line("2026-12-14T02:14:05.123456+00:00 web01 sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2", 1999)
    assert e.timestamp.year == 2026 and e.timestamp.second == 5


def test_iso_timestamp_z_suffix():
    e = parse_line("2026-12-14T02:14:05Z web01 sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2", 1999)
    assert e is not None


def test_double_space_day():
    e = parse_line("Dec  5 02:14:00 web01 sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2", 2026)
    assert e.timestamp.day == 5


def test_unknown_line_returns_none():
    assert parse_line("Dec 14 02:14:00 web01 cron[1]: (root) CMD (run-parts)", 2026) is None
    assert parse_line("garbage", 2026) is None


def test_parse_lines_counts_skipped_and_ignores_blank():
    lines = [
        "Dec 14 02:14:00 web01 sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2",
        "",
        "not a log line",
    ]
    r = parse_lines(lines, 2026)
    assert (len(r.events), r.total_lines, r.skipped_lines) == (1, 2, 1)


def test_year_rollover():
    lines = [
        "Dec 31 23:59:59 web01 sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2",
        "Jan  1 00:00:01 web01 sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2",
    ]
    r = parse_lines(lines, 2026)
    assert [e.timestamp.year for e in r.events] == [2026, 2027]

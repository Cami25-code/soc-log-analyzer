from __future__ import annotations

from datetime import datetime, timedelta

from soc_analyzer.detectors import analyze
from soc_analyzer.models import Event, EventType, Severity
from soc_analyzer.parser import parse_line

UFW = (
    "Dec 14 04:10:01 web01 kernel: [ 1234.567890] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb "
    "SRC=203.0.113.99 DST=192.0.2.1 LEN=44 TOS=0x00 PREC=0x00 TTL=52 ID=7 PROTO=TCP "
    "SPT=44321 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0"
)


def test_parse_ufw_block():
    e = parse_line(UFW, 2026)
    assert e.type == EventType.FIREWALL_BLOCK
    assert (e.src_ip, e.dst_ip, e.dst_port, e.protocol) == ("203.0.113.99", "192.0.2.1", 3389, "TCP")


def test_parse_iptables_prefix_drop():
    line = UFW.replace("[UFW BLOCK]", "IPTABLES-DROP:")
    assert parse_line(line, 2026).dst_port == 3389


def test_ufw_allow_is_not_a_block():
    assert parse_line(UFW.replace("[UFW BLOCK]", "[UFW ALLOW]"), 2026) is None


def test_icmp_without_port_is_skipped():
    line = UFW.replace("PROTO=TCP SPT=44321 DPT=3389", "PROTO=ICMP TYPE=8 CODE=0")
    assert parse_line(line, 2026) is None


T0 = datetime(2026, 12, 14, 4, 0, 0)


def fw(offset, port, ip="203.0.113.99"):
    return Event(timestamp=T0 + timedelta(seconds=offset), host="h", service="kernel",
                 type=EventType.FIREWALL_BLOCK, src_ip=ip, dst_ip="192.0.2.1", dst_port=port,
                 protocol="TCP", raw="")


def rules(alerts):
    return [a.rule for a in alerts]


def test_port_scan_threshold():
    assert "PORT_SCAN" not in rules(analyze([fw(i, 1000 + i) for i in range(9)]))
    assert "PORT_SCAN" in rules(analyze([fw(i, 1000 + i) for i in range(10)]))


def test_same_port_repeated_is_not_a_scan():
    assert analyze([fw(i, 23) for i in range(50)]) == []


def test_slow_scan_outside_window_is_quiet():
    assert "PORT_SCAN" not in rules(analyze([fw(i * 10, 1000 + i) for i in range(10)]))


def test_port_scan_severity_and_count():
    medium = analyze([fw(i, 1000 + i) for i in range(12)])[0]
    high = analyze([fw(i * 0.1, 1000 + i) for i in range(60)])[0]
    assert (medium.severity, medium.count) == (Severity.MEDIUM, 12)
    assert (high.severity, high.count) == (Severity.HIGH, 60)


def test_different_ips_not_merged():
    events = [fw(i, 1000 + i, ip="203.0.113.1") for i in range(6)] + [fw(i, 2000 + i, ip="203.0.113.2") for i in range(6)]
    assert "PORT_SCAN" not in rules(analyze(events))

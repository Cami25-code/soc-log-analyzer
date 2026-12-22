from __future__ import annotations

from soc_analyzer.api import routes
from soc_analyzer.sample import generate_sample_log

SAMPLE = "\n".join(generate_sample_log()) + "\n"


def upload(client, text=SAMPLE, name="auth.log", year=2026):
    return client.post(
        "/api/analyses",
        params={"year": year},
        files={"file": (name, text.encode(), "text/plain")},
    )


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_upload_sample(client):
    r = upload(client)
    assert r.status_code == 201
    body = r.json()
    assert (body["total_lines"], body["events_parsed"], body["skipped_lines"]) == (298, 298, 0)
    assert body["alert_count"] == 7 and len(body["alerts"]) == 7
    assert body["alerts"][0]["rule"] == "SUCCESS_AFTER_FAILURES"
    assert body["alerts"][0]["severity"] == "CRITICAL"
    assert sorted(a["rule"] for a in body["alerts"]).count("SSH_BRUTE_FORCE") == 2


def test_alert_fields_roundtrip_json_columns(client):
    scan = next(a for a in upload(client).json()["alerts"] if a["rule"] == "PORT_SCAN")
    assert scan["src_ip"] == "203.0.113.99" and scan["count"] == 60
    assert scan["details"]["distinct_ports"] == 60
    assert len(scan["evidence"]) == 5 and "UFW BLOCK" in scan["evidence"][0]
    assert scan["duration_seconds"] == 29.0


def test_list_and_get_analysis(client):
    first = upload(client, name="a.log").json()
    second = upload(client, name="b.log").json()
    listing = client.get("/api/analyses").json()
    assert [a["id"] for a in listing] == [second["id"], first["id"]]  # le plus récent d'abord
    assert len(client.get("/api/analyses", params={"limit": 1}).json()) == 1
    detail = client.get(f"/api/analyses/{first['id']}").json()
    assert detail["filename"] == "a.log" and len(detail["alerts"]) == 7


def test_unknown_analysis_404(client):
    assert client.get("/api/analyses/999").status_code == 404
    assert client.delete("/api/analyses/999").status_code == 404


def test_alert_filters(client):
    a = upload(client).json()
    upload(client)
    assert len(client.get("/api/alerts").json()) == 14
    assert len(client.get("/api/alerts", params={"analysis_id": a["id"]}).json()) == 7
    assert len(client.get("/api/alerts", params={"rule": "port_scan"}).json()) == 2
    assert len(client.get("/api/alerts", params={"min_severity": "critical"}).json()) == 2
    assert len(client.get("/api/alerts", params={"min_severity": "high", "analysis_id": a["id"]}).json()) == 4
    assert len(client.get("/api/alerts", params={"src_ip": "203.0.113.99"}).json()) == 2
    assert client.get("/api/alerts", params={"min_severity": "bogus"}).status_code == 422


def test_stats(client):
    upload(client)
    s = client.get("/api/stats").json()
    assert (s["analyses"], s["alerts"]) == (1, 7)
    assert s["by_severity"] == {"CRITICAL": 1, "HIGH": 3, "MEDIUM": 3}
    assert s["by_rule"]["SSH_BRUTE_FORCE"] == 2
    assert s["top_sources"][0] == {"src_ip": "192.0.2.77", "alerts": 2}


def test_stats_empty(client):
    s = client.get("/api/stats").json()
    assert (s["analyses"], s["alerts"], s["top_sources"]) == (0, 0, [])


def test_delete_cascades_to_alerts(client):
    a = upload(client).json()
    assert client.delete(f"/api/analyses/{a['id']}").status_code == 204
    assert client.get(f"/api/analyses/{a['id']}").status_code == 404
    assert client.get("/api/alerts").json() == []


def test_garbage_file_is_reported_not_crashed(client):
    r = upload(client, text="hello\nworld\n")
    assert r.status_code == 201
    body = r.json()
    assert (body["events_parsed"], body["skipped_lines"], body["alert_count"]) == (0, 2, 0)


def test_rejects_empty_oversized_and_bad_year(client, monkeypatch):
    assert upload(client, text="  \n").status_code == 422
    assert upload(client, year=1800).status_code == 422
    assert client.post("/api/analyses").status_code == 422
    monkeypatch.setattr(routes, "MAX_UPLOAD_BYTES", 10)
    assert upload(client).status_code == 413


def test_iso_timezone_stored_as_naive_utc(client):
    lines = [
        f"2026-12-14T02:14:{s:02d}+01:00 web01 sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2"
        for s in range(5)
    ]
    alert = upload(client, text="\n".join(lines)).json()["alerts"][0]
    assert alert["rule"] == "SSH_BRUTE_FORCE"
    assert alert["first_seen"].startswith("2026-12-14T01:14:00")  # 02:14 à +01:00 = 01:14 UTC

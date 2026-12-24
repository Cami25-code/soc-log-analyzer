from __future__ import annotations


def test_dashboard_page_and_assets(client):
    page = client.get("/")
    assert page.status_code == 200 and "SOC Log Analyzer" in page.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_dashboard_has_strict_csp_but_docs_do_not(client):
    csp = client.get("/").headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "content-security-policy" not in client.get("/docs").headers  # Swagger a besoin de son CDN
    assert client.get("/health").headers["x-content-type-options"] == "nosniff"


def test_dashboard_never_uses_innerhtml():
    # Les preuves viennent de logs potentiellement hostiles : interdit de les injecter comme HTML.
    from pathlib import Path

    from soc_analyzer.api.app import STATIC_DIR

    lines = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8").splitlines()
    source = "\n".join(line for line in lines if not line.strip().startswith("//"))  # hors commentaires
    assert "innerHTML" not in source and "insertAdjacentHTML" not in source and "document.write" not in source


def test_sample_endpoint(client):
    r = client.post("/api/analyses/sample")
    assert r.status_code == 201
    body = r.json()
    assert body["alert_count"] == 7 and body["filename"].startswith("sample_auth.log")
    assert client.get(f"/api/analyses/{body['id']}").status_code == 200

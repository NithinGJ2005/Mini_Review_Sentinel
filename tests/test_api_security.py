from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import pytest

from fastapi.testclient import TestClient

from app.models import Decision, Finding, ReviewResult, Severity
from app.server import create_app
from app.storage import ReviewStorage


def test_concurrent_8_thread_sqlite_wal_writes(tmp_path):
    db = str(tmp_path / "wal_stress.db")
    storage = ReviewStorage(db_path=db)

    def _write_one(idx: int) -> None:
        res = ReviewResult(
            decision=Decision.REJECTED,
            findings=[
                Finding(
                    file=f"f{idx}.py",
                    line=1,
                    finding="SQL Injection",
                    severity=Severity.HIGH,
                    evidence="e",
                    recommendation="r",
                    source="deterministic:ast",
                    decision="REJECTED",
                )
            ],
            static_risk=Severity.HIGH,
            llm_risk=Severity.LOW,
            llm_available=True,
            iterations=1,
            review_id=f"{idx:064x}",
        )
        storage.save_review(res, target=f"target_{idx}", file_count=1)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_write_one, range(24)))

    listed = storage.list_reviews(limit=50)
    assert listed["total"] == 24


def test_api_host_csrf_path_jail_and_export(tmp_path, monkeypatch):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "vuln.py").write_text("eval(user_input)\n", encoding="utf-8")
    outside = tmp_path / "secret_outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")

    monkeypatch.setenv("GOOGLE_API_KEY", "AIza" + "DummySecretKeyValueDoNotLeak1234567")
    app = create_app(
        workspace_root=ws,
        db_path=str(tmp_path / "api.db"),
        port=8765,
        session_token="test-tok-123",
        allow_testclient_host=True,
    )
    client = TestClient(app)

    # 1. Host header DNS-rebinding & Sec-Fetch-Site protection
    bad_host = client.get("/api/health", headers={"Host": "evil.attacker:8765"})
    assert bad_host.status_code == 403
    cross_site = client.get("/api/health", headers={"Sec-Fetch-Site": "cross-site"})
    assert cross_site.status_code == 403

    # 2. /api/health never leaks GOOGLE_API_KEY
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["llm_configured"] is True
    assert "AIzaDummySecretKeyValue" not in health.text

    # 3. Anti-CSRF on POST
    no_tok = client.post("/api/review", json={"target_type": "local", "target": "vuln.py", "use_llm": False})
    assert no_tok.status_code == 403

    bad_origin = client.post(
        "/api/review",
        json={"target_type": "local", "target": "vuln.py", "use_llm": False},
        headers={"X-Sentinel-Token": "test-tok-123", "Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403

    # 4. Workspace path jail
    escape = client.post(
        "/api/review",
        json={"target_type": "local", "target": str(outside), "use_llm": False},
        headers={"X-Sentinel-Token": "test-tok-123"},
    )
    assert escape.status_code == 403

    # 5. Valid local review + get + export (HTML, PDF, SARIF) + list + compare
    ok = client.post(
        "/api/review",
        json={"target_type": "local", "target": "vuln.py", "use_llm": False},
        headers={"X-Sentinel-Token": "test-tok-123"},
    )
    assert ok.status_code == 200
    body = ok.json()
    rid = body["review_id"]
    assert body["decision"] == "REJECTED"

    detail = client.get(f"/api/reviews/{rid}?include_snippets=true")
    assert detail.status_code == 200
    assert detail.json()["snippets"]

    exp_html = client.get(f"/api/reviews/{rid}/export?format=html")
    assert exp_html.status_code == 200
    assert "Content-Security-Policy" in exp_html.text

    exp_pdf = client.get(f"/api/reviews/{rid}/export?format=pdf")
    assert exp_pdf.status_code == 200
    assert exp_pdf.content.startswith(b"%PDF-")

    listed = client.get("/api/reviews")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    cmp_resp = client.get(f"/api/reviews/compare?base_id={rid}&head_id={rid}")
    assert cmp_resp.status_code == 200
    assert cmp_resp.json()["added"] == []

    # 6. Static Web UI SPA & zero-XSS check
    idx = client.get("/?token=test-tok-123")
    assert idx.status_code == 200
    assert "Mini ReviewSentinel" in idx.text
    assert "default-src 'self'" in idx.headers.get("Content-Security-Policy", "")
    js_resp = client.get("/static/app.js")
    assert js_resp.status_code == 200
    assert "innerHTML" not in js_resp.text
    assert "outerHTML" not in js_resp.text
    assert "document.write" not in js_resp.text
    css_resp = client.get("/static/app.css")
    assert css_resp.status_code == 200

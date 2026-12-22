from __future__ import annotations

import json
import pytest
from fastapi.testclient import TestClient

from app.git_repo import GitInvalidUrlError, _SafeRedirectHandler, validate_git_url, validate_remote_host_ssrf
from app.llm import DEFAULT_GEMINI_MODEL, GeminiLLM, _is_transient_llm_error, _normalize_gemini_model_id, _sanitize_error_message
from app.server import create_app


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/org/repo.git",
        "https://localhost/org/repo.git",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal/repo.git",
        "http://192.168.1.5/internal/repo.git",
        "http://172.16.0.2/internal/repo.git",
        "http://[::1]/org/repo.git",
        "http://[::ffff:127.0.0.1]/org/repo.git",
        "https://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_ssrf_blocks_private_loopback_and_metadata_urls(bad_url: str) -> None:
    with pytest.raises(GitInvalidUrlError):
        validate_git_url(bad_url, allow_file_url=False, check_ssrf=True)


def test_ssrf_blocks_file_url_when_disallowed() -> None:
    with pytest.raises(GitInvalidUrlError):
        validate_git_url("file:///etc/passwd", allow_file_url=False, check_ssrf=True)


def test_ssrf_allows_public_github_url_literal() -> None:
    # Literal IP check passes for documentation/public non-private IP; avoid DNS flakiness in offline tests.
    validate_remote_host_ssrf("93.184.216.34")


def test_safe_redirect_handler_blocks_non_https_and_loopback() -> None:
    handler = _SafeRedirectHandler()
    with pytest.raises(GitInvalidUrlError):
        handler.redirect_request(None, None, 302, "Found", {}, "http://github.com/org/repo")
    with pytest.raises(GitInvalidUrlError):
        handler.redirect_request(None, None, 302, "Found", {}, "https://127.0.0.1/secret")


def test_hosted_mode_blocks_local_scan_and_enforces_headers(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("SENTINEL_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINEL_ALLOW_HOSTED_LOCAL", raising=False)
    monkeypatch.delenv("SENTINEL_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("SENTINEL_ALLOWED_HOSTS", raising=False)

    app = create_app(
        workspace_root=tmp_path,
        db_path=str(tmp_path / "hosted.db"),
        hosted_mode=True,
        allow_testclient_host=True,
    )
    client = TestClient(app)

    health = client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert health.status_code == 200
    body = health.json()
    assert body["hosted"] is True
    assert body["local_scan_enabled"] is False
    assert body["auth_required"] is False
    assert health.headers.get("X-Frame-Options") == "DENY"
    assert "max-age=31536000" in health.headers.get("Strict-Transport-Security", "")

    local_attempt = client.post("/api/review", json={"target_type": "local", "target": ".", "use_llm": False})
    assert local_attempt.status_code == 403
    assert "disabled in hosted mode" in local_attempt.json()["detail"].lower()

    ssrf_attempt = client.post(
        "/api/review",
        json={"target_type": "git_url", "target": "http://169.254.169.254/latest/meta-data/", "use_llm": False},
    )
    assert ssrf_attempt.status_code == 400
    assert "blocked" in ssrf_attempt.json()["detail"].lower() or "private" in ssrf_attempt.json()["detail"].lower()

    file_attempt = client.post(
        "/api/review",
        json={"target_type": "git_url", "target": "file:///etc/passwd", "use_llm": False},
    )
    assert file_attempt.status_code == 400


def test_hosted_mode_api_token_and_allowed_origins(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_API_TOKEN", "prod-secret-token-xyz")
    monkeypatch.setenv("SENTINEL_ALLOWED_ORIGINS", "https://mini-review-sentinel-6avw.vercel.app")
    monkeypatch.setenv("SENTINEL_ALLOWED_HOSTS", "testserver,mini-review-sentinel-6avw.vercel.app")

    app = create_app(
        workspace_root=tmp_path,
        db_path=str(tmp_path / "hosted_auth.db"),
        hosted_mode=True,
        allow_testclient_host=True,
    )
    client = TestClient(app)

    assert client.get("/api/health").json()["auth_required"] is True

    # Missing token -> 401
    r1 = client.post(
        "/api/review",
        json={"target_type": "git_url", "target": "file:///etc/passwd", "use_llm": False},
        headers={"Origin": "https://mini-review-sentinel-6avw.vercel.app"},
    )
    assert r1.status_code == 401

    # Disallowed origin -> 403
    r2 = client.post(
        "/api/review",
        json={"target_type": "git_url", "target": "file:///etc/passwd", "use_llm": False},
        headers={
            "Origin": "https://evil.example.com",
            "Authorization": "Bearer prod-secret-token-xyz",
        },
    )
    assert r2.status_code == 403

    # Valid token + allowed origin proceeds past auth middleware (then fails URL validation with 400)
    r3 = client.post(
        "/api/review",
        json={"target_type": "git_url", "target": "file:///etc/passwd", "use_llm": False},
        headers={
            "Origin": "https://mini-review-sentinel-6avw.vercel.app",
            "Authorization": "Bearer prod-secret-token-xyz",
        },
    )
    assert r3.status_code == 400


def test_gemini_error_sanitization_and_transient_classification() -> None:
    secret_exc = RuntimeError("Invalid API key AIzaSyDummySecretValue12345678901234567 in request")
    sanitized = _sanitize_error_message(secret_exc)
    assert "AIzaSyDummySecretValue" not in sanitized
    assert "[REDACTED_KEY]" in sanitized

    assert _is_transient_llm_error(RuntimeError("HTTP 429 RESOURCE_EXHAUSTED")) is True
    assert _is_transient_llm_error(RuntimeError("503 Service Unavailable")) is True
    assert _is_transient_llm_error(TimeoutError("deadline exceeded")) is True
    assert _is_transient_llm_error(RuntimeError("401 Unauthorized invalid api key")) is False


def test_gemini_retries_transient_error_then_succeeds(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "AIzaDummyKeyForUnitTestOnly00000000000000")
    monkeypatch.setattr("app.llm.time.sleep", lambda _s: None)

    llm = GeminiLLM.__new__(GeminiLLM)
    llm.model_name = DEFAULT_GEMINI_MODEL
    llm.timeout_seconds = 5.0
    llm.max_retries = 2
    llm._has_system_instruction = True

    calls = {"n": 0}
    good_payload = json.dumps(
        {
            "risk": "LOW",
            "summary": "Clean sample",
            "needs_context": False,
            "context_questions": [],
            "findings": [],
        }
    )

    def _fake_call_once(_prompt: str) -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("429 RESOURCE_EXHAUSTED")
        return good_payload

    llm._call_once = _fake_call_once  # type: ignore[method-assign]
    review = llm.review("print('ok')")
    assert calls["n"] == 2
    assert review.risk.value == "LOW"
    assert review.findings == []


def test_gemini_does_not_retry_non_transient_auth_error(monkeypatch) -> None:
    monkeypatch.setattr("app.llm.time.sleep", lambda _s: None)

    llm = GeminiLLM.__new__(GeminiLLM)
    llm.model_name = DEFAULT_GEMINI_MODEL
    llm.timeout_seconds = 5.0
    llm.max_retries = 2
    llm._has_system_instruction = True

    calls = {"n": 0}

    def _fake_call_once(_prompt: str) -> str:
        calls["n"] += 1
        raise RuntimeError("401 invalid api_key=AIzaSySecretKeyValue12345678901234567")

    llm._call_once = _fake_call_once  # type: ignore[method-assign]
    with pytest.raises(RuntimeError) as exc_info:
        llm.review("print('ok')")
    assert calls["n"] == 1
    assert "AIzaSySecretKeyValue" not in str(exc_info.value)


def test_hosted_mode_protects_all_data_and_export_endpoints(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_API_TOKEN", "prod-secret-token-xyz")
    monkeypatch.setenv("SENTINEL_ALLOWED_HOSTS", "testserver")

    app = create_app(
        workspace_root=tmp_path,
        db_path=str(tmp_path / "hosted_all_auth.db"),
        hosted_mode=True,
        allow_testclient_host=True,
    )
    client = TestClient(app)

    # Health endpoint remains public
    assert client.get("/api/health").status_code == 200

    rid = "a" * 32
    for path in (
        "/api/reviews",
        f"/api/reviews/{rid}",
        f"/api/reviews/{rid}/export?format=json",
        f"/api/reviews/compare?base_id={rid}&head_id={rid}",
        "/api/jobs/nonexistent/events",
    ):
        resp = client.get(path)
        assert resp.status_code == 401, f"Expected 401 for unauthenticated GET {path}, got {resp.status_code}"

    # Authenticated GET /api/reviews succeeds
    authed = client.get("/api/reviews", headers={"Authorization": "Bearer prod-secret-token-xyz"})
    assert authed.status_code == 200


def test_hosted_mode_rate_limit_and_async_rejection(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("SENTINEL_API_TOKEN", raising=False)
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_PER_MIN", "2")
    monkeypatch.setenv("SENTINEL_ALLOWED_HOSTS", "testserver")

    app = create_app(
        workspace_root=tmp_path,
        db_path=str(tmp_path / "hosted_rl.db"),
        hosted_mode=True,
        allow_testclient_host=True,
    )
    client = TestClient(app)

    # First two requests pass rate limit (rejected by file:// validation -> 400)
    r1 = client.post("/api/review", json={"target_type": "git_url", "target": "file:///a", "use_llm": False})
    r2 = client.post("/api/review", json={"target_type": "git_url", "target": "file:///b", "use_llm": False})
    assert r1.status_code == 400
    assert r2.status_code == 400

    # Third request hits per-IP sliding-window rate limit -> 429
    r3 = client.post("/api/review", json={"target_type": "git_url", "target": "file:///c", "use_llm": False})
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers

    # async_mode=True in hosted mode returns 400 (with fresh app / fresh bucket)
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_PER_MIN", "10")
    app2 = create_app(
        workspace_root=tmp_path,
        db_path=str(tmp_path / "hosted_async.db"),
        hosted_mode=True,
        allow_testclient_host=True,
    )
    client2 = TestClient(app2)
    r_async = client2.post(
        "/api/review",
        json={"target_type": "git_url", "target": "https://github.com/org/repo.git", "async_mode": True, "use_llm": False},
    )
    assert r_async.status_code == 400
    assert "async_mode" in r_async.json()["detail"].lower()


def test_ssrf_blocks_mixed_public_and_private_dns_response(monkeypatch) -> None:
    def _fake_getaddrinfo(_host, _port, proto=0):
        return [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (2, 1, 6, "", ("10.0.0.42", 0)),
        ]

    monkeypatch.setattr("app.git_repo.socket.getaddrinfo", _fake_getaddrinfo)
    with pytest.raises(GitInvalidUrlError):
        validate_remote_host_ssrf("rebind.example.com")


def test_full_mocked_gemini_end_to_end_api_flow(tmp_path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app_sample.py").write_text("def handle(user_id):\n    return user_id\n", encoding="utf-8")

    monkeypatch.setenv("GOOGLE_API_KEY", "AIzaDummyKeyForUnitTestOnly00000000000000")
    seen_prompts: list[str] = []

    def _fake_init(self, model=None, timeout_seconds=30.0, max_retries=2):
        self.model_name = model or DEFAULT_GEMINI_MODEL
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._has_system_instruction = True

    def _fake_call_once(self, prompt: str) -> str:
        seen_prompts.append(prompt)
        return json.dumps(
            {
                "risk": "MEDIUM",
                "summary": "Missing authorization check",
                "needs_context": False,
                "context_questions": [],
                "findings": [
                    {
                        "file": "app_sample.py",
                        "line": 1,
                        "finding": "Missing Authorization Check",
                        "severity": "MEDIUM",
                        "evidence": "handle(user_id) returns data without verifying caller ownership",
                        "recommendation": "Check authenticated caller permissions before returning user data.",
                        "confidence": 0.72,
                    },
                    {
                        "file": "nonexistent_hallucinated.py",
                        "line": 1,
                        "finding": "Hallucinated Issue",
                        "severity": "HIGH",
                        "evidence": "does not exist",
                        "recommendation": "n/a",
                        "confidence": 0.9,
                    },
                ],
            }
        )

    monkeypatch.setattr(GeminiLLM, "__init__", _fake_init)
    monkeypatch.setattr(GeminiLLM, "_call_once", _fake_call_once)

    app = create_app(
        workspace_root=ws,
        db_path=str(tmp_path / "e2e_llm.db"),
        session_token="tok-e2e",
        allow_testclient_host=True,
    )
    client = TestClient(app)
    resp = client.post(
        "/api/review",
        json={"target_type": "local", "target": "app_sample.py", "use_llm": True},
        headers={"X-Sentinel-Token": "tok-e2e"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(seen_prompts) == 1
    assert "def handle(user_id):" in seen_prompts[0]
    assert body["llm_available"] is True
    assert body["llm_status"] == "COMPLETED"
    assert body["decision"] == "REVIEW_REQUIRED"
    assert any(f["finding"] == "Missing Authorization Check" and f["source"] == "llm" for f in body["findings"])
    assert not any(f["file"] == "nonexistent_hallucinated.py" for f in body["findings"])
    assert any("nonexistent_hallucinated.py" in n for n in body["notes"])


def test_gemini_default_model_and_env_override_normalization(monkeypatch) -> None:
    assert DEFAULT_GEMINI_MODEL == "gemini-3.5-flash-lite"
    assert _normalize_gemini_model_id(None) == "gemini-3.5-flash-lite"
    assert _normalize_gemini_model_id("") == "gemini-3.5-flash-lite"
    assert _normalize_gemini_model_id("  models/gemini-3.5-flash-lite  ") == "gemini-3.5-flash-lite"
    assert _normalize_gemini_model_id("gemini-custom-preview") == "gemini-custom-preview"

    monkeypatch.setenv("GOOGLE_API_KEY", "AIzaDummyKeyForUnitTestOnly00000000000000")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    llm_default = GeminiLLM()
    assert llm_default.model_name == "gemini-3.5-flash-lite"

    monkeypatch.setenv("GEMINI_MODEL", "models/gemini-2.5-pro")
    llm_override = GeminiLLM()
    assert llm_override.model_name == "gemini-2.5-pro"


def test_gemini_ga_sdk_receives_normalized_model_id(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "AIzaDummyKeyForUnitTestOnly00000000000000")
    monkeypatch.setenv("GEMINI_MODEL", "models/gemini-3.5-flash-lite")

    captured: dict[str, object] = {}

    class _FakeModels:
        def generate_content(self, *, model, contents, config):
            captured["model"] = model
            captured["contents"] = contents
            return type(
                "_Resp",
                (),
                {
                    "text": json.dumps(
                        {
                            "risk": "LOW",
                            "summary": "OK",
                            "needs_context": False,
                            "context_questions": [],
                            "findings": [],
                        }
                    )
                },
            )()

    class _FakeClient:
        models = _FakeModels()

    class _FakeTypes:
        @staticmethod
        def GenerateContentConfig(**kwargs):
            return kwargs

        @staticmethod
        def HttpOptions(**kwargs):
            return kwargs

    llm = GeminiLLM()
    llm._use_ga_sdk = True
    llm._genai_types = _FakeTypes()
    llm.client = _FakeClient()
    review = llm.review("x = 1\n")
    assert captured["model"] == "gemini-3.5-flash-lite"
    assert review.risk.value == "LOW"


def test_gemini_404_model_not_found_produces_clear_degraded_diagnostic(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "AIzaDummyKeyForUnitTestOnly00000000000000")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-old-removed-model")
    monkeypatch.setattr("app.llm.time.sleep", lambda _s: None)

    calls = {"n": 0}

    llm = GeminiLLM()

    def _fake_call_once(_prompt: str) -> str:
        calls["n"] += 1
        raise RuntimeError("404 NOT_FOUND: models/gemini-old-removed-model is not found for API version v1beta")

    llm._call_once = _fake_call_once  # type: ignore[method-assign]

    sample = tmp_path / "clean.py"
    sample.write_text("x = 1\n", encoding="utf-8")

    from app.reviewer import ReviewEngine

    engine = ReviewEngine(llm, db_path=str(tmp_path / "model404.db"))
    result = engine.review_files([str(sample)], base_dir=str(tmp_path))

    assert calls["n"] == 1  # No wasteful retries on 404
    assert result.llm_available is False
    assert result.llm_status.value == "ERROR"
    assert result.decision.value == "DEGRADED_REVIEW_REQUIRED"
    assert result.llm_error is not None
    assert "gemini-old-removed-model" in result.llm_error
    assert "GEMINI_MODEL" in result.llm_error
    assert "gemini-3.5-flash-lite" in result.llm_error


def test_hosted_domain_allowlist_and_userinfo_differential_blocked() -> None:
    with pytest.raises(GitInvalidUrlError):
        validate_git_url("https://github.com@127.0.0.1/org/repo.git", allow_file_url=False, check_ssrf=False)
    with pytest.raises(GitInvalidUrlError):
        validate_git_url("https://evil.example.com/org/repo.git", allow_file_url=False, hosted_allowlist=True)
    # Allowlisted host passes structural check without DNS
    validate_git_url("https://github.com/org/repo.git", allow_file_url=False, check_ssrf=False, hosted_allowlist=True)


def test_redirect_handler_blocks_disallowed_host() -> None:
    handler = _SafeRedirectHandler()
    with pytest.raises(GitInvalidUrlError):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.com/archive.zip")


def test_zip_bomb_guard_rejects_excessive_compression_ratio(tmp_path) -> None:
    import zipfile
    from app.git_repo import GitCloneError, _extract_safe_py_from_zip

    zpath = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("repo/big.py", "a = 1\n" * 50_000)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with pytest.raises(GitCloneError, match="compression ratio|zip-bomb"):
        _extract_safe_py_from_zip(zpath, out_dir.resolve(), max_compression_ratio=50.0)


def test_ast_sliced_bundle_reduces_large_repo_and_prioritizes_findings() -> None:
    from app.models import Finding, Severity
    from app.reviewer import build_ast_sliced_bundle

    file_texts = {
        "tests/test_noise.py": ("def test_noop():\n    pass\n\n" * 200),
        "app/auth.py": "def login(u, p):\n    return eval(u)\n",
        "app/util.py": ("def helper(x):\n    return x + 1\n\n" * 200),
    }
    findings = [
        Finding(
            file="app/auth.py",
            line=2,
            finding="Dangerous use of eval",
            severity=Severity.HIGH,
            evidence="eval(u)",
            recommendation="Remove eval",
            source="deterministic:ast",
        )
    ]
    bundle, was_sliced, packed_chars, total_raw = build_ast_sliced_bundle(file_texts, findings, max_chars=600)
    assert was_sliced is True
    assert packed_chars <= 600
    assert packed_chars < total_raw
    assert "app/auth.py" in bundle
    assert "eval(u)" in bundle


def test_llm_substring_grounding_filters_mismatched_snippet(tmp_path) -> None:
    from app.llm import MockLLM
    from app.reviewer import ReviewEngine

    sample = tmp_path / "svc.py"
    sample.write_text("def greet(name):\n    return f'hi {name}'\n", encoding="utf-8")

    mock = MockLLM(
        [
            {
                "risk": "HIGH",
                "summary": "Mixed grounded and ungrounded",
                "needs_context": False,
                "context_questions": [],
                "findings": [
                    {
                        "file": "svc.py",
                        "line": 2,
                        "finding": "Hallucinated SQLi",
                        "severity": "HIGH",
                        "evidence": "Claims SQL injection",
                        "evidence_snippet": "cursor.execute(query)",
                        "recommendation": "Use params",
                        "confidence": 0.9,
                    },
                    {
                        "file": "svc.py",
                        "line": 2,
                        "finding": "Grounded Note",
                        "severity": "LOW",
                        "evidence": "Returns raw greeting string",
                        "evidence_snippet": "return f'hi {name}'",
                        "recommendation": "Escape if rendered as HTML",
                        "confidence": 0.6,
                    },
                ],
            }
        ]
    )
    engine = ReviewEngine(mock, db_path=str(tmp_path / "ground.db"))
    res = engine.review_files([str(sample)], base_dir=str(tmp_path))
    assert not any(f.finding == "Hallucinated SQLi" for f in res.findings)
    assert any(f.finding == "Grounded Note" for f in res.findings)
    assert any("ungrounded" in n.lower() for n in res.notes)


def test_build_snippets_map_and_sync_review_response_include_snippets(tmp_path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "vuln.py").write_text("a = 1\nb = 2\neval(user_input)\nc = 3\n", encoding="utf-8")

    app = create_app(
        workspace_root=ws,
        db_path=str(tmp_path / "snip.db"),
        session_token="tok-snip",
        allow_testclient_host=True,
    )
    client = TestClient(app)
    resp = client.post(
        "/api/review",
        json={"target_type": "local", "target": "vuln.py", "use_llm": False},
        headers={"X-Sentinel-Token": "tok-snip"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "snippets" in body
    assert "vuln.py:3" in body["snippets"]
    assert any("eval(user_input)" in ln for ln in body["snippets"]["vuln.py:3"]["lines"])


def test_cross_site_top_level_navigation_allowed_but_api_and_post_blocked(tmp_path) -> None:
    app = create_app(
        workspace_root=tmp_path,
        db_path=str(tmp_path / "nav.db"),
        hosted_mode=True,
        allow_testclient_host=True,
    )
    client = TestClient(app)

    # Clicking link from GitHub README / About / LinkedIn sends cross-site + navigate + document
    nav = client.get(
        "/",
        headers={
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
        },
    )
    assert nav.status_code == 200
    assert "Mini ReviewSentinel" in nav.text

    # Cross-site /api/* GET still blocked
    api_get = client.get(
        "/api/health",
        headers={
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
        },
    )
    assert api_get.status_code == 403

    # Cross-site POST still blocked
    api_post = client.post(
        "/api/review",
        json={"target_type": "git_url", "target": "https://github.com/org/repo.git", "use_llm": False},
        headers={
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
        },
    )
    assert api_post.status_code == 403

    # Cross-site iframe/embed on "/" still blocked
    iframe = client.get(
        "/",
        headers={
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "iframe",
        },
    )
    assert iframe.status_code == 403

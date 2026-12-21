from __future__ import annotations

import json
import pytest
from fastapi.testclient import TestClient

from app.git_repo import GitInvalidUrlError, _SafeRedirectHandler, validate_git_url, validate_remote_host_ssrf
from app.llm import GeminiLLM, _is_transient_llm_error, _sanitize_error_message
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
    llm.model_name = "gemini-2.5-flash"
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
    llm.model_name = "gemini-2.5-flash"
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

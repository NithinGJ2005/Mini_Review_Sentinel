from __future__ import annotations

import hashlib
import json
from pathlib import Path

from app.decision import evaluate_decision, format_finding_examples
from app.llm import DisabledLLM, UnavailableLLM
from app.models import Decision, Finding, LLMStatus, ReviewResult, Severity
from app.reporting import format_degraded_banner, format_llm_risk_cell, format_verdict_label, to_html, to_markdown
from app.reporting_pdf import to_pdf_bytes
from app.reviewer import ReviewEngine
from app.static_analysis import load_detect_secrets_baseline, scan_python


def _write(tmp_path: Path, rel_path: str, content: str) -> str:
    p = tmp_path / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return str(p)


def test_case1_synthetic_staging_and_sqli_payload_timed_out(tmp_path):
    """Case 1: Synthetic staging/rollback test password literals + SQL injection payload + LLM TIMED_OUT
    -> 0 HIGH, DEGRADED_REVIEW_REQUIRED (NOT REJECTED)."""
    src = (
        'password = "Valid-Password-123!"\n'
        'admin_password = "AdminPassword123!"\n'
        "sqli_payload = \"'; DROP TABLE users; --\"\n"
    )
    f = _write(tmp_path, "tests/security/test_staging_provisioning_and_rollback.py", src)
    eng = ReviewEngine(UnavailableLLM(), db_path=str(tmp_path / "case1.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    highs = [x for x in res.findings if x.severity == Severity.HIGH]
    assert len(highs) == 0
    assert res.llm_status == LLMStatus.TIMED_OUT
    assert res.llm_available is False
    assert res.decision == Decision.DEGRADED_REVIEW_REQUIRED
    assert res.decision != Decision.REJECTED
    assert not any("DROP TABLE" in x.evidence for x in res.findings)


def test_case2_high_entropy_literal_in_tests_timed_out(tmp_path):
    """Case 2: High-entropy random literal in tests/ (no pragma) + LLM TIMED_OUT
    -> 0 HIGH / 0 MED / 1 LOW, DEGRADED_REVIEW_REQUIRED."""
    src = 'secret = "f3a9c8e1b2d47605a9b8c7d6e5f40312a8b7c6d5"\n'
    f = _write(tmp_path, "tests/security/test_rotation.py", src)
    eng = ReviewEngine(UnavailableLLM(), db_path=str(tmp_path / "case2.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    highs = [x for x in res.findings if x.severity == Severity.HIGH]
    meds = [x for x in res.findings if x.severity == Severity.MEDIUM]
    lows = [x for x in res.findings if x.severity == Severity.LOW]
    assert len(highs) == 0
    assert len(meds) == 0
    assert len(lows) == 1
    assert lows[0].is_test_path is True
    assert lows[0].tier == 2
    assert lows[0].confidence <= 0.40
    assert res.llm_status == LLMStatus.TIMED_OUT
    assert res.decision == Decision.DEGRADED_REVIEW_REQUIRED


def test_case3_real_format_github_pat_in_tests_timed_out(tmp_path):
    """Case 3: Real-format GitHub PAT (ghp_...) pasted in tests/ + LLM TIMED_OUT
    -> 1 HIGH, REJECTED (DEGRADED: LLM TIMED_OUT)."""
    pat = "ghp_" + "a9B8c7D6e5F4g3H2j1K0m9N8p7Q6r5S4t3U2"
    src = f'token = "{pat}"\n'
    f = _write(tmp_path, "tests/integration/test_auth.py", src)
    eng = ReviewEngine(UnavailableLLM(), db_path=str(tmp_path / "case3.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    highs = [x for x in res.findings if x.severity == Severity.HIGH]
    assert len(highs) == 1
    assert highs[0].tier == 1
    assert 0.85 <= highs[0].confidence <= 0.98
    assert res.llm_status == LLMStatus.TIMED_OUT
    assert res.decision == Decision.REJECTED
    assert format_verdict_label(res) == "REJECTED (DEGRADED: LLM TIMED_OUT)"
    assert any("REJECTED (DEGRADED: LLM TIMED_OUT)" in n for n in res.notes)


def test_case4_high_entropy_jwt_secret_in_prod_disabled(tmp_path):
    """Case 4: Real-format 32-char random JWT_SECRET in app/config.py + LLM DISABLED
    -> 1 HIGH, REJECTED."""
    src = 'JWT_SECRET = "9fK2mP7xQ4vL8nR1wT6yB3cH5jD9sA2e"\n'
    f = _write(tmp_path, "app/config.py", src)
    eng = ReviewEngine(DisabledLLM(), db_path=str(tmp_path / "case4.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    highs = [x for x in res.findings if x.severity == Severity.HIGH]
    assert len(highs) == 1
    assert highs[0].tier == 2
    assert highs[0].is_test_path is False
    assert 0.75 <= highs[0].confidence < 1.0
    assert res.llm_status == LLMStatus.DISABLED
    assert res.decision == Decision.REJECTED
    assert format_llm_risk_cell(res.llm_status, res.llm_risk) == "DISABLED"


def test_case5_aws_key_in_examples_disabled(tmp_path):
    """Case 5: Real-format AWS key (AKIA...) in examples/secrets.py + LLM DISABLED
    -> 1 HIGH, REJECTED."""
    aws_key = "AKIA" + "7X9K2M4P6Q8R1S3T"
    src = f'API_KEY = "{aws_key}"\n'
    f = _write(tmp_path, "examples/secrets.py", src)
    eng = ReviewEngine(DisabledLLM(), db_path=str(tmp_path / "case5.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    highs = [x for x in res.findings if x.severity == Severity.HIGH]
    assert len(highs) == 1
    assert highs[0].tier == 1
    assert 0.85 <= highs[0].confidence <= 0.98
    assert res.llm_status == LLMStatus.DISABLED
    assert res.decision == Decision.REJECTED


def test_case6_env_lookup_in_prod_disabled(tmp_path):
    """Case 6: Production os.getenv("JWT_SECRET") in app/config.py + LLM DISABLED
    -> 0 findings, APPROVED."""
    src = 'import os\nJWT_SECRET = os.getenv("JWT_SECRET")\n'
    f = _write(tmp_path, "app/config.py", src)
    eng = ReviewEngine(DisabledLLM(), db_path=str(tmp_path / "case6.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    assert len(res.findings) == 0
    assert res.llm_status == LLMStatus.DISABLED
    assert res.decision == Decision.APPROVED


def test_low_only_test_advisory_with_llm_disabled_returns_approved_with_warnings(tmp_path):
    src = 'secret = "f3a9c8e1b2d47605a9b8c7d6e5f40312a8b7c6d5"\n'
    f = _write(tmp_path, "tests/test_advisory.py", src)
    eng = ReviewEngine(DisabledLLM(), db_path=str(tmp_path / "adv.db"))
    res = eng.review_files([f], base_dir=tmp_path)

    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.LOW
    assert res.decision == Decision.APPROVED_WITH_WARNINGS


def test_suppressions_and_baseline_logged_in_audit_notes(tmp_path):
    secret_val = "f3a9c8e1b2d47605a9b8c7d6e5f40312a8b7c6d5"
    hashed = hashlib.sha1(secret_val.encode("utf-8")).hexdigest()
    baseline = {
        "results": {
            "app/legacy.py": [
                {"hashed_secret": hashed, "is_secret": False, "line_number": 1}
            ]
        }
    }
    (tmp_path / ".secrets.baseline").write_text(json.dumps(baseline), encoding="utf-8")
    entries = load_detect_secrets_baseline(tmp_path)
    assert ("app/legacy.py", hashed) in entries

    notes: list[str] = []
    findings = scan_python(
        str(tmp_path / "app/legacy.py"),
        f'secret = "{secret_val}"\napi_key = "9fK2mP7xQ4vL8nR1wT6yB3cH5jD9sA2e"  # pragma: allowlist secret\n',
        rel_path="app/legacy.py",
        baseline_entries=entries,
        notes_out=notes,
    )
    assert len(findings) == 0
    assert any(".secrets.baseline" in n for n in notes)
    assert any("Suppressed SEC-T2-GENERIC" in n for n in notes)


def test_reporting_degraded_banner_and_bounded_notes():
    many_findings = [
        Finding(
            file=f"tests/test_file_{i % 3}.py",
            line=10 + i,
            finding="Hard-coded secret",
            severity=Severity.HIGH,
            evidence="High-specificity test.",
            recommendation="Rotate.",
            source="deterministic:provider-regex",
            confidence=0.93,
            tier=1,
            is_test_path=True,
        )
        for i in range(45)
    ]
    summary = format_finding_examples(many_findings, max_examples=3)
    assert "(+42 more across 3 file(s))" in summary

    res = ReviewResult(
        decision=Decision.REJECTED,
        findings=many_findings,
        static_risk=Severity.HIGH,
        llm_risk=Severity.LOW,
        llm_available=False,
        iterations=1,
        review_id="36543928d61b84b8" + "0" * 48,
        cached=False,
        notes=[f"REJECTED (DEGRADED: LLM TIMED_OUT): {summary}"],
        llm_status=LLMStatus.TIMED_OUT,
        llm_error="TimeoutError: LLM unavailable",
    )
    assert format_llm_risk_cell(res.llm_status, res.llm_risk) == "TIMED OUT (DEGRADED)"
    assert format_degraded_banner(res) is not None

    html_out = to_html(res, target_label="https://github.com/NithinGJ2005/AeroGrid_AI")
    assert "TIMED OUT (DEGRADED)" in html_out
    assert "OFF / N/A" not in html_out
    assert "degraded-banner" in html_out
    assert "REJECTED (DEGRADED: LLM TIMED_OUT)" in html_out

    md_out = to_markdown(res)
    assert "TIMED OUT (DEGRADED)" in md_out
    assert "DEGRADED SCAN" in md_out

    pdf_bytes = to_pdf_bytes(res, target_label="https://github.com/NithinGJ2005/AeroGrid_AI")
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000
    # Monospace font Courier embedded for unambiguous AeroGrid_AI target rendering
    assert b"Courier" in pdf_bytes

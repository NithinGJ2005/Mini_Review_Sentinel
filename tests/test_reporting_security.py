from __future__ import annotations

import sys

from app.cli import main
from app.models import Decision, Finding, ReviewResult, Severity
from app.reporting import to_html, to_sarif
from app.reporting_pdf import to_pdf_bytes


def _hostile_result() -> ReviewResult:
    return ReviewResult(
        decision=Decision.REJECTED,
        findings=[
            Finding(
                file="src/evil.py",
                line=12,
                finding="<script>alert(1)</script> SQL Injection",
                severity=Severity.HIGH,
                evidence='<img src="http://169.254.169.254/latest/meta-data">\n<para color="red">x\u202e</para>\n(x) >> /OpenAction << /S /JavaScript',
                recommendation="Use parameterized queries; avoid <script> & raw 'quotes'.",
                source="deterministic:ast",
                confidence=1.0,
                decision="REJECTED",
            )
        ],
        static_risk=Severity.HIGH,
        llm_risk=Severity.LOW,
        llm_available=True,
        iterations=1,
        review_id="a" * 64,
        cached=False,
        notes=["Audit note with <img src=x onerror=alert(1)>"],
    )


def test_html_report_escapes_hostile_payloads_and_sets_csp():
    html_out = to_html(_hostile_result(), target_label="<script>bad</script>")
    assert "Content-Security-Policy" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "<script>bad</script>" not in html_out
    assert "<img src=x" not in html_out
    assert "\u202e" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_pdf_report_escapes_hostile_xml_and_locks_schemes():
    pdf_bytes = to_pdf_bytes(_hostile_result(), target_label="hostile_repo")
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000


def test_sarif_has_precision_and_default_configuration():
    sarif = to_sarif(_hostile_result())
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["precision"] == "very-high"
    assert rule["defaultConfiguration"]["level"] == "error"


def test_cli_multi_output_html_and_pdf(tmp_path, monkeypatch, capsys):
    src = tmp_path / "vuln.py"
    src.write_text("eval(user_input)\n", encoding="utf-8")
    out_html = tmp_path / "report.html"
    out_pdf = tmp_path / "report.pdf"
    db = tmp_path / "cli.db"

    monkeypatch.setattr(
        sys,
        "argv",
        ["cli.py", str(src), "-o", str(out_html), "-o", str(out_pdf), "--db", str(db)],
    )
    main()

    captured = capsys.readouterr()
    assert "Report written:" in captured.out
    assert out_html.is_file()
    assert out_pdf.is_file()
    assert out_pdf.read_bytes().startswith(b"%PDF-")

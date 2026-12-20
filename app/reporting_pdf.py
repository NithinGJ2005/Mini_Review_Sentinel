from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape as xml_escape

from .models import Decision, ReviewResult, Severity
from .reporting import (
    format_audit_notes,
    format_degraded_banner,
    format_llm_risk_cell,
    format_verdict_label,
    sanitize_report_text,
    sort_findings_deterministically,
)


def _xml_safe(text: str, max_len: int = 2000) -> str:
    return xml_escape(sanitize_report_text(text, max_len=max_len), {'"': "&quot;", "'": "&apos;"})


def to_pdf_bytes(result: ReviewResult, target_label: str = "") -> bytes:
    try:
        from reportlab import rl_config
        from reportlab.graphics.shapes import Drawing, Rect, String
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import LETTER
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires reportlab>=4.0.4. Install it with 'pip install reportlab' or use '--format html'."
        ) from exc

    # Lock down external URI/file dereferencing inside ReportLab (CVE-2020-28463 mitigation).
    rl_config.trustedSchemes = []
    rl_config.trustedHosts = []

    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Mini ReviewSentinel Report - {sanitize_report_text(target_label or result.review_id[:12], 80)}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("RS_Title", parent=styles["Heading1"], fontSize=18, spaceAfter=4)
    sub_style = ParagraphStyle("RS_Sub", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#475569"), spaceAfter=10)
    h2_style = ParagraphStyle("RS_H2", parent=styles["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=6)
    body_style = ParagraphStyle("RS_Body", parent=styles["Normal"], fontSize=9.5, leading=13, wordWrap="CJK")
    code_style = ParagraphStyle("RS_Code", parent=styles["Code"], fontName="Courier", fontSize=7.5, leading=10, wordWrap="CJK")

    verdict_color = {
        Decision.APPROVED: colors.HexColor("#15803d"),
        Decision.APPROVED_WITH_WARNINGS: colors.HexColor("#2563eb"),
        Decision.REVIEW_REQUIRED: colors.HexColor("#b45309"),
        Decision.DEGRADED_REVIEW_REQUIRED: colors.HexColor("#c2410c"),
        Decision.REJECTED: colors.HexColor("#b91c1c"),
    }[result.decision]
    verdict_label = format_verdict_label(result)
    llm_cell = format_llm_risk_cell(result.llm_status, result.llm_risk)
    banner_text = format_degraded_banner(result)
    banner_style = ParagraphStyle(
        "RS_Banner",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#9a3412"),
        wordWrap="CJK",
    )

    ordered = sort_findings_deterministically(result.findings)
    counts = Counter(f.severity.value for f in ordered)
    file_counts = Counter(f.file for f in ordered)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Use Courier monospace for target URL/name so uppercase 'I' vs lowercase 'l' (e.g. AeroGrid_AI) is unambiguous.
    story: list[object] = [
        Paragraph("Mini ReviewSentinel — Security Audit Report", title_style),
        Paragraph(
            f'Target: <font name="Courier"><b>{_xml_safe(target_label or "local", 240)}</b></font> &nbsp;|&nbsp; '
            f"Review ID: <b>{_xml_safe(result.review_id[:16])}</b> &nbsp;|&nbsp; {_xml_safe(timestamp)}",
            sub_style,
        ),
    ]

    if banner_text:
        banner_tbl = Table(
            [[Paragraph(f"<b>WARNING:</b> {_xml_safe(banner_text, 600)}", banner_style)]],
            colWidths=[7.0 * inch],
        )
        banner_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff7ed")),
                    ("BOX", (0, 0), (-1, -1), 1.0, colors.HexColor("#f97316")),
                    ("LINEBEFORE", (0, 0), (0, -1), 4.0, colors.HexColor("#ea580c")),
                    ("PADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.extend([banner_tbl, Spacer(1, 8)])

    kpi_table = Table(
        [
            ["Decision", "Static Risk", "LLM Risk", "Findings (H/M/L)", "Iterations / Cached"],
            [
                verdict_label,
                result.static_risk.value,
                llm_cell,
                f"{counts.get('HIGH', 0)} / {counts.get('MEDIUM', 0)} / {counts.get('LOW', 0)}",
                f"{result.iterations} / {'Cached' if result.cached else 'Fresh'}",
            ],
        ],
        colWidths=[1.85 * inch, 0.95 * inch, 1.35 * inch, 1.35 * inch, 1.5 * inch],
        splitInRow=1,
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("BACKGROUND", (0, 1), (0, 1), verdict_color),
                ("TEXTCOLOR", (0, 1), (0, 1), colors.white),
                ("FONTNAME", (0, 1), (0, 1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([kpi_table, Spacer(1, 10)])

    # Pure-vector horizontal severity bar chart (no matplotlib).
    max_cnt = max(1, counts.get("HIGH", 0), counts.get("MEDIUM", 0), counts.get("LOW", 0))
    chart = Drawing(480, 66)
    bars = [
        ("HIGH", counts.get("HIGH", 0), colors.HexColor("#dc2626"), 46),
        ("MEDIUM", counts.get("MEDIUM", 0), colors.HexColor("#d97706"), 26),
        ("LOW", counts.get("LOW", 0), colors.HexColor("#2563eb"), 6),
    ]
    for label, val, col, y in bars:
        width = max(2, int((val / max_cnt) * 340))
        chart.add(String(0, y + 3, f"{label} ({val})", fontSize=8, fillColor=colors.HexColor("#1e293b")))
        chart.add(Rect(85, y, width, 13, fillColor=col, strokeColor=None))
    story.extend([Paragraph("Severity Distribution", h2_style), chart])

    if file_counts:
        top_rows = [["File", "Findings"]] + [[_xml_safe(fn, 90), str(cnt)] for fn, cnt in file_counts.most_common(10)]
        top_tbl = Table(top_rows, colWidths=[5.8 * inch, 1.2 * inch], repeatRows=1, splitInRow=1)
        top_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.extend([Paragraph("Top Affected Files", h2_style), top_tbl])

    story.append(Paragraph(f"Structured Findings ({len(ordered)})", h2_style))
    if not ordered:
        story.append(Paragraph("No security or quality findings reported.", body_style))
    else:
        for f in ordered:
            f_dec = f.decision or "REVIEW_REQUIRED"
            card = [
                Paragraph(
                    f"<b>[{_xml_safe(f.severity.value)}] {_xml_safe(f.finding, 180)}</b> "
                    f"&nbsp;—&nbsp; <i>{_xml_safe(f.file, 120)}:{f.line}</i>",
                    body_style,
                ),
                Paragraph(
                    f"Source: {_xml_safe(f.source)} | Confidence: {f.confidence:.2f} | Decision: <b>{_xml_safe(f_dec)}</b>",
                    sub_style,
                ),
                Preformatted(sanitize_report_text(f.evidence, 1500), code_style),
                Paragraph(f"<b>Recommendation:</b> {_xml_safe(f.recommendation, 1500)}", body_style),
                Spacer(1, 8),
            ]
            story.append(KeepTogether(card))

    audit_notes = format_audit_notes(result)
    if audit_notes:
        story.append(Paragraph("Audit Notes &amp; Suppressions", h2_style))
        for note in audit_notes:
            story.append(Paragraph(f"&bull; {_xml_safe(note, 2000)}", body_style))

    doc.build(story)
    return buf.getvalue()

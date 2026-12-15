from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
import re
from typing import Any

from .models import Decision, Finding, ReviewResult, Severity

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
_REPORT_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def sanitize_report_text(text: str, max_len: int = 2000) -> str:
    cleaned = _REPORT_CONTROL_RE.sub("", str(text))
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def sort_findings_deterministically(findings: list[Finding]) -> list[Finding]:
    sev_order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
    return sorted(findings, key=lambda f: (f.file.replace("\\", "/"), sev_order.get(f.severity, 3), f.line, f.finding))


def _sarif_level(severity: Severity) -> str:
    if severity == Severity.HIGH:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _rule_id(finding_name: str) -> str:
    slug = "".join(c if c.isalnum() else "-" for c in finding_name.lower()).strip("-")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return f"RS-{slug[:40] or 'finding'}"


def to_sarif(result: ReviewResult) -> dict[str, Any]:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in sort_findings_deterministically(result.findings):
        rid = _rule_id(f.finding)
        precision = "very-high" if f.source.startswith("deterministic") else "medium"
        sec_sev = {Severity.HIGH: "9.0", Severity.MEDIUM: "6.0", Severity.LOW: "3.0"}[f.severity]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f.finding,
                "shortDescription": {"text": f.finding},
                "help": {"text": f.recommendation},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
                "properties": {"precision": precision, "security-severity": sec_sev},
            }
        uri = f.file.replace("\\", "/").lstrip("/")
        fp_hash = hashlib.sha256(f"{uri}:{rid}:{f.line}".encode("utf-8")).hexdigest()[:32]
        results.append(
            {
                "ruleId": rid,
                "level": _sarif_level(f.severity),
                "message": {"text": sanitize_report_text(f"{f.finding}: {f.evidence} Recommendation: {f.recommendation}")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp_hash},
                "properties": {
                    "source": f.source,
                    "confidence": round(f.confidence, 3),
                    "decision": f.decision or "REVIEW_REQUIRED",
                    "precision": precision,
                    "security-severity": sec_sev,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Mini ReviewSentinel",
                        "informationUri": "https://github.com/NithinGJ2005/Mini_Review_Sentinel",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
                "properties": {
                    "decision": result.decision.value,
                    "static_risk": result.static_risk.value,
                    "llm_risk": result.llm_risk.value,
                    "review_id": result.review_id,
                    "cached": result.cached,
                },
            }
        ],
    }


def to_markdown(result: ReviewResult) -> str:
    ordered = sort_findings_deterministically(result.findings)
    lines = [
        "## Mini ReviewSentinel Report",
        "",
        f"- **Decision:** `{result.decision.value}`",
        f"- **Static Risk:** `{result.static_risk.value}` | **LLM Risk:** `{result.llm_risk.value}` | **Iterations:** `{result.iterations}`",
        f"- **Findings:** `{len(ordered)}` | **Cached:** `{result.cached}`",
        "",
    ]

    if ordered:
        by_sev = {
            "HIGH": sum(1 for f in ordered if f.severity == Severity.HIGH),
            "MEDIUM": sum(1 for f in ordered if f.severity == Severity.MEDIUM),
            "LOW": sum(1 for f in ordered if f.severity == Severity.LOW),
        }
        lines.append(f"**Summary by severity:** HIGH: {by_sev['HIGH']}, MEDIUM: {by_sev['MEDIUM']}, LOW: {by_sev['LOW']}")
        lines.append("")
        for f in ordered:
            f_dec = f.decision or "REVIEW_REQUIRED"
            lines.extend(
                [
                    f"### [{f.severity.value}] {sanitize_report_text(f.finding, 200)} (`{sanitize_report_text(f.file, 300)}:{f.line}`)",
                    f"- **Source:** `{f.source}` (confidence `{f.confidence:.2f}`) | **Decision:** `{f_dec}`",
                    f"- **Evidence:** {sanitize_report_text(f.evidence)}",
                    f"- **Recommendation:** {sanitize_report_text(f.recommendation)}",
                    "",
                ]
            )
    else:
        lines.append("No security or quality findings reported.")
        lines.append("")

    if result.notes:
        lines.append("### Notes")
        for note in result.notes:
            lines.append(f"- {sanitize_report_text(note)}")
        lines.append("")

    return "\n".join(lines)


def to_html(result: ReviewResult, target_label: str = "") -> str:
    esc = lambda s: html.escape(sanitize_report_text(s), quote=True)
    ordered = sort_findings_deterministically(result.findings)
    counts = Counter(f.severity.value for f in ordered)
    file_counts = Counter(f.file for f in ordered)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    verdict_cls = {
        Decision.APPROVED: "verdict-approved",
        Decision.REVIEW_REQUIRED: "verdict-review",
        Decision.REJECTED: "verdict-rejected",
    }[result.decision]

    cards_html: list[str] = []
    for f in ordered:
        sev_cls = f"sev-{f.severity.value.lower()}"
        f_dec = f.decision or "REVIEW_REQUIRED"
        cards_html.append(
            f'<article class="card">'
            f'<div class="card-head">'
            f'<span class="pill {sev_cls}">{esc(f.severity.value)}</span>'
            f'<strong>{esc(f.finding)}</strong>'
            f'<span class="loc">{esc(f.file)}:{f.line}</span>'
            f'</div>'
            f'<div class="meta">Source: <code>{esc(f.source)}</code> | Confidence: {f.confidence:.2f} | Decision: <code>{esc(f_dec)}</code></div>'
            f'<div class="label">Evidence</div><pre>{esc(f.evidence)}</pre>'
            f'<div class="label">Recommendation</div><p>{esc(f.recommendation)}</p>'
            f'</article>'
        )

    top_files_rows = "".join(
        f"<tr><td><code>{esc(fname)}</code></td><td>{cnt}</td></tr>"
        for fname, cnt in file_counts.most_common(10)
    ) or '<tr><td colspan="2">No findings</td></tr>'

    notes_items = "".join(f"<li>{esc(n)}</li>" for n in result.notes) or "<li>None</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';">
<title>Mini ReviewSentinel Report - {esc(target_label or result.review_id[:12])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #111827; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 980px; margin: 0 auto; background: #fff; padding: 28px; border-radius: 10px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }}
  .hero {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 20px; }}
  .verdict {{ padding: 8px 16px; border-radius: 999px; font-weight: 700; font-size: 14px; color: #fff; }}
  .verdict-approved {{ background: #15803d; }}
  .verdict-review {{ background: #b45309; }}
  .verdict-rejected {{ background: #b91c1c; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: #f1f5f9; padding: 12px; border-radius: 8px; }}
  .kpi .k-label {{ font-size: 12px; color: #475569; text-transform: uppercase; }}
  .kpi .k-val {{ font-size: 18px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 20px; font-size: 14px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
  .card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; margin-bottom: 12px; break-inside: avoid; }}
  .card-head {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }}
  .loc {{ margin-left: auto; font-family: monospace; font-size: 13px; color: #334155; }}
  .pill {{ padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 700; color: #fff; }}
  .sev-high {{ background: #dc2626; }}
  .sev-medium {{ background: #d97706; }}
  .sev-low {{ background: #2563eb; }}
  .meta {{ font-size: 12px; color: #475569; margin-bottom: 8px; }}
  .label {{ font-size: 12px; font-weight: 600; color: #334155; margin-top: 6px; }}
  pre {{ background: #0f172a; color: #f8fafc; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .container {{ box-shadow: none; padding: 0; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="hero">
    <div>
      <h1 style="margin:0;font-size:22px;">Mini ReviewSentinel Report</h1>
      <div style="font-size:13px;color:#475569;">Target: <code>{esc(target_label or "local")}</code> | Review ID: <code>{esc(result.review_id[:16])}</code> | {esc(timestamp)}</div>
    </div>
    <div class="verdict {verdict_cls}">{esc(result.decision.value)}</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="k-label">Static Risk</div><div class="k-val">{esc(result.static_risk.value)}</div></div>
    <div class="kpi"><div class="k-label">LLM Risk</div><div class="k-val">{esc(result.llm_risk.value if result.llm_available else "OFF / N/A")}</div></div>
    <div class="kpi"><div class="k-label">Findings (H/M/L)</div><div class="k-val">{counts.get("HIGH",0)} / {counts.get("MEDIUM",0)} / {counts.get("LOW",0)}</div></div>
    <div class="kpi"><div class="k-label">Iterations / Status</div><div class="k-val">{result.iterations} / {"Cached" if result.cached else "Fresh"}</div></div>
  </div>
  <h2 style="font-size:16px;">Top Affected Files</h2>
  <table><thead><tr><th>File</th><th>Findings</th></tr></thead><tbody>{top_files_rows}</tbody></table>
  <h2 style="font-size:16px;">Findings ({len(ordered)})</h2>
  {"".join(cards_html) or "<p>No security or quality findings reported.</p>"}
  <h2 style="font-size:16px;">Audit Notes</h2>
  <ul>{notes_items}</ul>
</div>
</body>
</html>"""


def format_result(result: ReviewResult, fmt: str, target_label: str = "") -> str:
    if fmt == "json":
        return json.dumps(result.as_dict(), indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), indent=2)
    if fmt == "markdown":
        return to_markdown(result)
    if fmt == "html":
        return to_html(result, target_label=target_label)

    out = [
        f"Decision: {result.decision.value}",
        f"Static risk: {result.static_risk.value} | LLM risk: {result.llm_risk.value} | Iterations: {result.iterations}",
    ]
    for f in result.findings:
        f_decision = f.decision or ("REJECTED" if result.decision == Decision.REJECTED and f.severity == Severity.HIGH else "REVIEW_REQUIRED")
        out.append(
            f"\n{f.file}:{f.line}\n\nFinding: {f.finding}\nSeverity: {f.severity.value}\n\n"
            f"Evidence:\n{f.evidence}\n\nRecommendation:\n{f.recommendation}\n\nDecision:\n{f_decision}"
        )
    if result.notes:
        out.append("\nNotes:")
        for note in result.notes:
            out.append(f"- {note}")
    return "\n".join(out)

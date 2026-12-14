from __future__ import annotations

import json
from typing import Any

from .models import Decision, ReviewResult, Severity

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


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

    for f in result.findings:
        rid = _rule_id(f.finding)
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f.finding,
                "shortDescription": {"text": f.finding},
                "help": {"text": f.recommendation},
            }
        results.append(
            {
                "ruleId": rid,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.finding}: {f.evidence} Recommendation: {f.recommendation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "source": f.source,
                    "confidence": round(f.confidence, 3),
                    "decision": f.decision or "REVIEW_REQUIRED",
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
                        "informationUri": "https://github.com/Mini_Review_Sentinel",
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
    lines = [
        "## Mini ReviewSentinel Report",
        "",
        f"- **Decision:** `{result.decision.value}`",
        f"- **Static Risk:** `{result.static_risk.value}` | **LLM Risk:** `{result.llm_risk.value}` | **Iterations:** `{result.iterations}`",
        f"- **Findings:** `{len(result.findings)}` | **Cached:** `{result.cached}`",
        "",
    ]

    if result.findings:
        by_sev = {
            "HIGH": sum(1 for f in result.findings if f.severity == Severity.HIGH),
            "MEDIUM": sum(1 for f in result.findings if f.severity == Severity.MEDIUM),
            "LOW": sum(1 for f in result.findings if f.severity == Severity.LOW),
        }
        lines.append(f"**Summary by severity:** HIGH: {by_sev['HIGH']}, MEDIUM: {by_sev['MEDIUM']}, LOW: {by_sev['LOW']}")
        lines.append("")
        for f in result.findings:
            f_dec = f.decision or "REVIEW_REQUIRED"
            lines.extend(
                [
                    f"### [{f.severity.value}] {f.finding} (`{f.file}:{f.line}`)",
                    f"- **Source:** `{f.source}` (confidence `{f.confidence:.2f}`) | **Decision:** `{f_dec}`",
                    f"- **Evidence:** {f.evidence}",
                    f"- **Recommendation:** {f.recommendation}",
                    "",
                ]
            )
    else:
        lines.append("No security or quality findings reported.")
        lines.append("")

    if result.notes:
        lines.append("### Notes")
        for note in result.notes:
            lines.append(f"- {note}")
        lines.append("")

    return "\n".join(lines)


def format_result(result: ReviewResult, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result.as_dict(), indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), indent=2)
    if fmt == "markdown":
        return to_markdown(result)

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

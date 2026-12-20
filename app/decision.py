from __future__ import annotations

from .models import Decision, Finding, LLMStatus, Severity


def max_risk(findings: list[Finding]) -> Severity:
    if any(f.severity == Severity.HIGH for f in findings):
        return Severity.HIGH
    if any(f.severity == Severity.MEDIUM for f in findings):
        return Severity.MEDIUM
    return Severity.LOW


def format_finding_examples(findings: list[Finding], max_examples: int = 3) -> str:
    if not findings:
        return ""
    by_file: dict[str, int] = {}
    for f in findings:
        by_file[f.file] = by_file.get(f.file, 0) + 1
    shown = "; ".join(f"'{f.finding}' at {f.file}:{f.line}" for f in findings[:max_examples])
    remainder = len(findings) - min(len(findings), max_examples)
    if remainder > 0:
        return f"{shown} (+{remainder} more across {len(by_file)} file(s))"
    return shown


def _blocking_high_findings(static_findings: list[Finding]) -> list[Finding]:
    return [
        f
        for f in static_findings
        if f.severity == Severity.HIGH
        and (
            (f.tier == 1 and f.confidence >= 0.85)
            or (f.tier == 2 and not f.is_test_path and f.confidence >= 0.75)
        )
    ]


def evaluate_decision(
    findings: list[Finding],
    llm_status: LLMStatus,
    llm_risk: Severity | None = None,
) -> tuple[Decision, str]:
    blocking_high = _blocking_high_findings(findings)
    medium_findings = [f for f in findings if f.severity == Severity.MEDIUM]
    low_findings = [f for f in findings if f.severity == Severity.LOW]
    llm_degraded = llm_status in (LLMStatus.TIMED_OUT, LLMStatus.ERROR)

    # 1. High-confidence Tier-1 provider keys or production high-entropy Tier-2 secrets ALWAYS reject
    if blocking_high:
        banner = (
            f"REJECTED (DEGRADED: LLM {llm_status.value}) - {len(blocking_high)} high-confidence deterministic finding(s)"
            if llm_degraded
            else f"REJECTED - {len(blocking_high)} high-confidence deterministic finding(s)"
        )
        return Decision.REJECTED, banner

    # 2. LLM outage without blocking deterministic hits -> honest DEGRADED_REVIEW_REQUIRED
    if llm_degraded:
        return (
            Decision.DEGRADED_REVIEW_REQUIRED,
            f"WARNING: LLM second-opinion {llm_status.value}. Static-only scan found "
            f"{len(medium_findings)} MEDIUM / {len(low_findings)} LOW findings; human review or retry required.",
        )

    # 3. Completed LLM HIGH risk without deterministic confirmation -> human review
    if llm_status == LLMStatus.COMPLETED and llm_risk == Severity.HIGH:
        return Decision.REVIEW_REQUIRED, "LLM flagged HIGH risk without deterministic Tier-1 confirmation; human triage required."

    # 4. Non-blocking static findings
    if medium_findings:
        return Decision.REVIEW_REQUIRED, f"{len(medium_findings)} MEDIUM static finding(s) require review."
    if low_findings:
        return Decision.APPROVED_WITH_WARNINGS, f"Approved with {len(low_findings)} LOW advisory finding(s)."

    mode = "Static-Only (LLM Disabled)" if llm_status == LLMStatus.DISABLED else "Full Static + LLM"
    return Decision.APPROVED, f"No blocking findings ({mode})."


def resolve(
    static_findings: list[Finding],
    llm_findings: list[Finding],
    llm_available: bool,
    analysis_incomplete: bool = False,
    llm_status: LLMStatus | None = None,
) -> tuple[Decision, Severity, Severity, list[str]]:
    if llm_status is None:
        llm_status = LLMStatus.COMPLETED if llm_available else LLMStatus.ERROR

    blocking_high = _blocking_high_findings(static_findings)
    static_risk = max_risk(static_findings)
    llm_risk = max_risk(llm_findings) if llm_status == LLMStatus.COMPLETED else Severity.LOW
    llm_degraded = llm_status in (LLMStatus.TIMED_OUT, LLMStatus.ERROR)
    notes: list[str] = []

    # 1. Calibrated deterministic blocking gate:
    # Only high-confidence Tier-1 findings or production (non-test) high-entropy Tier-2 findings reject.
    if blocking_high:
        details = format_finding_examples(blocking_high, max_examples=3)
        if llm_degraded:
            notes.append(
                f"REJECTED (DEGRADED: LLM {llm_status.value}): Deterministic HIGH-risk finding is authoritative "
                f"({len(blocking_high)} blocking: {details})."
            )
        else:
            notes.append(
                f"Deterministic HIGH-risk finding is authoritative for rejection ({len(blocking_high)} blocking: {details})."
            )
        if llm_status == LLMStatus.COMPLETED and llm_risk == Severity.LOW:
            notes.append(f"LLM disagreed (reported LOW risk); deterministic rule for {details} wins because evidence is reproducible.")
        return Decision.REJECTED, static_risk, llm_risk, notes

    # 2. LLM outage without blocking findings -> honest DEGRADED_REVIEW_REQUIRED
    if llm_degraded:
        medium_count = sum(1 for f in static_findings if f.severity == Severity.MEDIUM)
        low_count = sum(1 for f in static_findings if f.severity == Severity.LOW)
        notes.append(
            f"WARNING: LLM second-opinion {llm_status.value}. Static-only scan found "
            f"{medium_count} MEDIUM / {low_count} LOW findings; human review or retry required."
        )
        return Decision.DEGRADED_REVIEW_REQUIRED, static_risk, llm_risk, notes

    # 3. Completed LLM HIGH risk -> require human review rather than auto-rejecting.
    if llm_status == LLMStatus.COMPLETED and llm_risk == Severity.HIGH:
        high_llm = [f for f in llm_findings if f.severity == Severity.HIGH]
        details = format_finding_examples(high_llm, max_examples=3) or "contextual concern"
        notes.append(f"LLM HIGH-risk contextual concern triggers human review rather than automatic rejection ({details}).")
        if static_risk == Severity.LOW:
            notes.append(f"Static analysis was LOW, so probabilistic signal ({details}) is escalated conservatively.")
        return Decision.REVIEW_REQUIRED, static_risk, llm_risk, notes

    if static_risk == Severity.MEDIUM or llm_risk == Severity.MEDIUM:
        notes.append("Medium-risk evidence requires human review.")
        return Decision.REVIEW_REQUIRED, static_risk, llm_risk, notes

    if analysis_incomplete:
        notes.append("Incomplete static analysis (unparseable, binary, or skipped file) requires human review rather than automatic approval.")
        return Decision.REVIEW_REQUIRED, static_risk, llm_risk, notes

    if any(f.severity == Severity.LOW for f in static_findings) or any(f.severity == Severity.LOW for f in llm_findings):
        low_count = sum(1 for f in (*static_findings, *llm_findings) if f.severity == Severity.LOW)
        mode = "Static-Only (LLM Disabled)" if llm_status == LLMStatus.DISABLED else "Full Static + LLM"
        notes.append(f"Approved with {low_count} non-blocking LOW advisory finding(s) ({mode}).")
        return Decision.APPROVED_WITH_WARNINGS, static_risk, llm_risk, notes

    if llm_status == LLMStatus.DISABLED:
        notes.append("LLM review intentionally disabled (static-only mode).")

    return Decision.APPROVED, static_risk, llm_risk, notes

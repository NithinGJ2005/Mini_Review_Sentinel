from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

from .decision import resolve
from .llm import DisabledLLM, LLMClient, SYSTEM_PROMPT
from .models import Decision, Finding, LLMStatus, ReviewResult, Severity
from .static_analysis import load_detect_secrets_baseline, scan_file

ANALYZER_VERSION = "7"
PROMPT_HASH = hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:16]
MAX_ITERATIONS = 2
DEFAULT_MAX_FILE_BYTES = 1_048_576  # 1 MiB per file
DEFAULT_MAX_TOTAL_BYTES = 10_485_760  # 10 MiB total review input
DEFAULT_MAX_FILES = 1000
EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    ".env",
    "__pycache__",
    ".pytest_cache",
    "build",
    "dist",
}

_DELIMITER_RE = re.compile(
    r"(</?UNTRUSTED_SOURCE>|SOURCE_BUNDLE_(?:BEGIN|END)|ADDITIONAL_CONTEXT_(?:BEGIN|END))",
    re.IGNORECASE,
)
_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufe00-\ufe0f\U000e0000-\U000e007f]"
)


def _is_link_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(isjunction and isjunction(p))


def collect_python_files(paths: list[str], extra_excluded_dirs: set[str] | None = None) -> list[str]:
    excluded = EXCLUDED_DIRS | extra_excluded_dirs if extra_excluded_dirs else EXCLUDED_DIRS
    collected: set[str] = set()
    result: list[str] = []

    for path_str in paths:
        p = Path(path_str)
        if not p.exists():
            if path_str not in collected:
                collected.add(path_str)
                result.append(path_str)
            continue

        if _is_link_or_junction(p):
            continue

        if p.is_file():
            if any(part in excluded for part in p.parts):
                continue
            canon = str(p)
            if canon not in collected:
                collected.add(canon)
                result.append(canon)
        elif p.is_dir():
            for root, dirs, files in os.walk(p, followlinks=False):
                dirs[:] = [
                    d for d in dirs
                    if d not in excluded and not d.endswith(".egg-info") and not _is_link_or_junction(Path(root) / d)
                ]
                dirs.sort()
                for file in sorted(files):
                    if file.endswith(".py"):
                        fpath_obj = Path(root) / file
                        if _is_link_or_junction(fpath_obj):
                            continue
                        fpath = str(fpath_obj)
                        if fpath not in collected:
                            collected.add(fpath)
                            result.append(fpath)

    return sorted(result)


def extract_context_keywords(question: str) -> set[str]:
    stop_words = {"the", "and", "for", "where", "what", "how", "defined", "does", "with", "from", "this", "that", "have", "been"}
    keywords: set[str] = set()
    tokens = re.findall(r"[A-Za-z0-9_.]+", question)
    for token in tokens:
        clean = token.strip(".").lower()
        if len(clean) >= 3 and clean not in stop_words:
            keywords.add(clean)
        sub_parts = re.split(r"[_.]", token)
        for part in sub_parts:
            camel_parts = re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?=[A-Z][a-z]|\b)", part)
            for cp in camel_parts:
                cp_lower = cp.lower()
                if len(cp_lower) >= 3 and cp_lower not in stop_words:
                    keywords.add(cp_lower)
    return keywords


def _escape_delimiter(match: re.Match[str]) -> str:
    token = match.group(0)
    if token.startswith("<"):
        return "<\\" + token[1:]
    idx = token.rfind("_")
    return token[:idx] + "_\\" + token[idx + 1 :]


def sanitize_source_for_prompt(source: str) -> str:
    cleaned = _CONTROL_AND_BIDI_RE.sub("", source)
    return _DELIMITER_RE.sub(_escape_delimiter, cleaned)


def _sanitize_label(label: str) -> str:
    return _CONTROL_AND_BIDI_RE.sub("", label).replace("\n", " ").replace("\r", " ")


class ReviewEngine:
    def __init__(
        self,
        llm: LLMClient,
        db_path: str = "review_history.db",
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_files: int = DEFAULT_MAX_FILES,
    ):
        self.llm = llm
        self.db_path = db_path
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_files = max_files
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS reviews (review_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS file_static_cache "
                "(file_hash TEXT NOT NULL, analyzer_version TEXT NOT NULL, payload TEXT NOT NULL, "
                "PRIMARY KEY (file_hash, analyzer_version))"
            )

    def _llm_cache_key(self) -> str:
        cls_name = type(self.llm).__name__
        model_name = getattr(self.llm, "model_name", "")
        return f"{cls_name}:{model_name}"

    @staticmethod
    def review_id(
        files: list[str],
        base_dir: Path | None = None,
        llm_key: str = "",
        config_key: str = "",
    ) -> str:
        h = hashlib.sha256()
        h.update(f"v={ANALYZER_VERSION}|p={PROMPT_HASH}|llm={llm_key}|cfg={config_key}\0".encode("utf-8"))
        for file in sorted(files):
            p = Path(file)
            if p.is_symlink() or not p.is_file():
                continue
            try:
                data = p.read_bytes()
            except OSError:
                continue
            rel_name = file
            if base_dir:
                try:
                    rel_name = p.resolve().relative_to(base_dir).as_posix()
                except ValueError:
                    rel_name = file
            h.update(rel_name.encode("utf-8"))
            h.update(b"\0")
            h.update(data)
        return h.hexdigest()

    def _cached(self, review_id: str) -> ReviewResult | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            if not row:
                return None
            try:
                data = json.loads(row[0])
                raw_status = data.get("llm_status")
                if raw_status:
                    llm_status = LLMStatus(raw_status)
                else:
                    llm_status = LLMStatus.COMPLETED if data["llm_available"] else LLMStatus.ERROR
                return ReviewResult(
                    decision=Decision(data["decision"]),
                    findings=[
                        Finding(
                            file=f["file"],
                            line=f["line"],
                            finding=f["finding"],
                            severity=Severity(f["severity"]),
                            evidence=f["evidence"],
                            recommendation=f["recommendation"],
                            source=f["source"],
                            confidence=f.get("confidence", 0.95),
                            decision=f.get("decision"),
                            tier=f.get("tier", 1),
                            is_test_path=f.get("is_test_path", False),
                            entropy=f.get("entropy", 0.0),
                            rule_id=f.get("rule_id", ""),
                        )
                        for f in data["findings"]
                    ],
                    static_risk=Severity(data["static_risk"]),
                    llm_risk=Severity(data["llm_risk"]),
                    llm_available=data["llm_available"],
                    iterations=data["iterations"],
                    review_id=data["review_id"],
                    cached=True,
                    notes=data["notes"],
                    llm_status=llm_status,
                    llm_error=data.get("llm_error"),
                )
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                conn.execute("DELETE FROM reviews WHERE review_id = ?", (review_id,))
                return None

    def _save(self, result: ReviewResult) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO reviews(review_id, payload) VALUES (?, ?)",
                (result.review_id, json.dumps(result.as_dict())),
            )

    def _get_cached_static(self, file_hash: str) -> tuple[list[Finding], str | None] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload FROM file_static_cache WHERE file_hash = ? AND analyzer_version = ?",
                (file_hash, ANALYZER_VERSION),
            ).fetchone()
            if not row:
                return None
            try:
                data = json.loads(row[0])
                findings = [
                    Finding(
                        file=f["file"],
                        line=f["line"],
                        finding=f["finding"],
                        severity=Severity(f["severity"]),
                        evidence=f["evidence"],
                        recommendation=f["recommendation"],
                        source=f["source"],
                        confidence=f.get("confidence", 0.95),
                        tier=f.get("tier", 1),
                        is_test_path=f.get("is_test_path", False),
                        entropy=f.get("entropy", 0.0),
                        rule_id=f.get("rule_id", ""),
                    )
                    for f in data.get("findings", [])
                ]
                return findings, data.get("error")
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                conn.execute(
                    "DELETE FROM file_static_cache WHERE file_hash = ? AND analyzer_version = ?",
                    (file_hash, ANALYZER_VERSION),
                )
                return None

    def _save_cached_static(self, file_hash: str, findings: list[Finding], error: str | None) -> None:
        payload = {
            "findings": [f.as_dict() for f in findings],
            "error": error,
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO file_static_cache(file_hash, analyzer_version, payload) VALUES (?, ?, ?)",
                (file_hash, ANALYZER_VERSION, json.dumps(payload)),
            )

    def review_files(self, files: list[str], base_dir: str | Path | None = None) -> ReviewResult:
        files = collect_python_files(files)
        base_path = Path(base_dir).resolve() if base_dir else None

        def to_rel(fpath: str) -> str:
            if not base_path:
                return fpath
            try:
                return Path(fpath).resolve().relative_to(base_path).as_posix()
            except ValueError:
                return fpath

        llm_key = self._llm_cache_key()
        config_key = f"{self.max_file_bytes}:{self.max_total_bytes}:{self.max_files}"

        # Single-pass file read: compute review_id and cache raw bytes for non-cached runs.
        h = hashlib.sha256()
        h.update(f"v={ANALYZER_VERSION}|p={PROMPT_HASH}|llm={llm_key}|cfg={config_key}\0".encode("utf-8"))
        file_entries: list[tuple[str, str, bytes | None, str | None]] = []
        if len(files) > self.max_files:
            trunc_note = f"File count ({len(files)}) exceeded limit ({self.max_files}); truncated."
            files = files[:self.max_files]
        else:
            trunc_note = None

        for file in files:
            rel_file = to_rel(file)
            p = Path(file)
            if base_path:
                try:
                    resolved = p.resolve()
                    if not resolved.is_relative_to(base_path):
                        file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: Path escapes repository root"))
                        continue
                except OSError as exc:
                    file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: {exc}"))
                    continue
            if _is_link_or_junction(p):
                file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: Symbolic links and junctions are not analyzed"))
                continue
            if not p.is_file():
                file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: File not found or not a regular file"))
                continue
            try:
                file_size = p.stat().st_size
            except OSError as exc:
                file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: {exc}"))
                continue
            if file_size > self.max_file_bytes:
                file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: File size ({file_size} bytes) exceeds limit ({self.max_file_bytes})"))
                continue
            try:
                raw_bytes = p.read_bytes()
            except OSError as exc:
                file_entries.append((file, rel_file, None, f"Static analysis skipped {rel_file}: {exc}"))
                continue
            h.update(rel_file.encode("utf-8"))
            h.update(b"\0")
            h.update(raw_bytes)
            file_entries.append((file, rel_file, raw_bytes, None))

        rid = h.hexdigest()
        cached = self._cached(rid)
        if cached:
            return cached

        if not files:
            empty_disabled = self.llm is None or isinstance(self.llm, DisabledLLM)
            empty_status = LLMStatus.DISABLED if empty_disabled else LLMStatus.COMPLETED
            result = ReviewResult(
                decision=Decision.APPROVED,
                findings=[],
                static_risk=Severity.LOW,
                llm_risk=Severity.LOW,
                llm_available=not empty_disabled,
                iterations=0,
                review_id=rid,
                notes=["No Python files to review."],
                llm_status=empty_status,
                llm_error=None,
            )
            self._save(result)
            return result

        static_findings: list[Finding] = []
        analysis_notes: list[str] = [trunc_note] if trunc_note else []
        source_parts: list[str] = []
        file_texts: dict[str, str] = {}
        submitted_files: dict[str, int] = {}
        basename_map: dict[str, str] = {}
        ambiguous_basenames: set[str] = set()
        total_bytes = 0
        baseline_entries = load_detect_secrets_baseline(base_path) if base_path else set()

        analysis_incomplete = trunc_note is not None
        for file, rel_file, raw_bytes, skip_reason in file_entries:
            if skip_reason is not None or raw_bytes is None:
                if skip_reason:
                    analysis_notes.append(skip_reason)
                analysis_incomplete = True
                continue
            if total_bytes + len(raw_bytes) > self.max_total_bytes:
                analysis_notes.append(f"Static analysis skipped {rel_file}: Total review size limit ({self.max_total_bytes} bytes) reached")
                analysis_incomplete = True
                continue
            try:
                source = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                analysis_notes.append(f"Static analysis skipped {rel_file}: {exc}")
                analysis_incomplete = True
                continue

            total_bytes += len(raw_bytes)
            file_texts[rel_file] = source
            line_count = max(1, len(source.splitlines()))
            submitted_files[rel_file] = line_count
            bname = Path(rel_file).name
            if bname in basename_map and basename_map[bname] != rel_file:
                ambiguous_basenames.add(bname)
            else:
                basename_map[bname] = rel_file

            file_hash = hashlib.sha256(raw_bytes).hexdigest()
            cached_static = None if baseline_entries else self._get_cached_static(file_hash)
            if cached_static is not None:
                raw_findings, error = cached_static
                findings = [
                    Finding(
                        file=rel_file,
                        line=f.line,
                        finding=f.finding,
                        severity=f.severity,
                        evidence=f.evidence,
                        recommendation=f.recommendation,
                        source=f.source,
                        confidence=f.confidence,
                        tier=f.tier,
                        is_test_path=f.is_test_path,
                        entropy=f.entropy,
                        rule_id=f.rule_id,
                    )
                    for f in raw_findings
                ]
            else:
                file_notes: list[str] = []
                findings, error = scan_file(
                    file,
                    source=source,
                    rel_path=rel_file,
                    baseline_entries=baseline_entries,
                    notes_out=file_notes,
                )
                analysis_notes.extend(file_notes)
                if not baseline_entries:
                    self._save_cached_static(file_hash, findings, error)
                if base_path:
                    p = Path(file)
                    findings = [
                        Finding(
                            file=rel_file,
                            line=f.line,
                            finding=f.finding,
                            severity=f.severity,
                            evidence=f.evidence.replace(str(p), rel_file),
                            recommendation=f.recommendation,
                            source=f.source,
                            confidence=f.confidence,
                            decision=f.decision,
                            tier=f.tier,
                            is_test_path=f.is_test_path,
                            entropy=f.entropy,
                            rule_id=f.rule_id,
                        )
                        for f in findings
                    ]
            static_findings.extend(findings)
            if error:
                analysis_notes.append(error.replace(str(Path(file)), rel_file))
                analysis_incomplete = True
            safe_source = sanitize_source_for_prompt(source)
            safe_label = _sanitize_label(rel_file)
            source_parts.append(f"FILE: {safe_label}\n<UNTRUSTED_SOURCE>\n{safe_source}\n</UNTRUSTED_SOURCE>")

        # Free raw bytes list immediately before LLM calls
        file_entries.clear()

        def _validate_llm_findings(raw_findings: list[Finding]) -> list[Finding]:
            validated: list[Finding] = []
            for f in raw_findings:
                candidate = to_rel(f.file)
                if candidate not in submitted_files:
                    bname = Path(candidate).name
                    if bname in basename_map and bname not in ambiguous_basenames:
                        candidate = basename_map[bname]
                    else:
                        analysis_notes.append(f"Ignored LLM finding for unsubmitted file '{f.file}'.")
                        continue
                max_line = submitted_files[candidate]
                if f.line > max_line:
                    analysis_notes.append(f"Ignored LLM finding at {candidate}:{f.line} (exceeds {max_line} lines).")
                    continue
                validated.append(
                    Finding(
                        file=candidate,
                        line=f.line,
                        finding=f.finding,
                        severity=f.severity,
                        evidence=f.evidence,
                        recommendation=f.recommendation,
                        source=f.source,
                        confidence=f.confidence,
                        decision=f.decision,
                    )
                )
            return validated

        bundle = "\n\n".join(source_parts)
        source_parts.clear()
        llm_findings: list[Finding] = []
        llm_available = False
        llm_status = LLMStatus.DISABLED
        llm_error: str | None = None
        iterations = 0
        context = ""
        notes = list(analysis_notes)
        seen_context_requests: set[str] = set()

        if self.llm is None or isinstance(self.llm, DisabledLLM):
            llm_status = LLMStatus.DISABLED
            llm_available = False
        else:
            llm_status = LLMStatus.COMPLETED
            llm_available = True
            while iterations < MAX_ITERATIONS:
                iterations += 1
                try:
                    review = self.llm.review(bundle, additional_context=context)
                    llm_findings = _validate_llm_findings(review.findings)
                    if review.needs_context and iterations < MAX_ITERATIONS:
                        question_key = "|".join(review.context_questions)
                        if question_key in seen_context_requests:
                            notes.append("Repeated context request blocked by termination guard.")
                            break
                        seen_context_requests.add(question_key)
                        context = self._provide_context(review.context_questions, files, base_dir=base_path, file_texts=file_texts)
                        continue
                    break
                except TimeoutError as exc:
                    llm_available = False
                    llm_status = LLMStatus.TIMED_OUT
                    llm_error = f"TimeoutError: {exc or 'LLM unavailable'}"
                    notes.append(f"DEGRADED SCAN: LLM second-opinion TIMED_OUT ({llm_error}). Decision reflects static rules only.")
                    break
                except Exception as exc:
                    llm_available = False
                    llm_status = LLMStatus.ERROR
                    llm_error = f"{type(exc).__name__}: {exc}"
                    notes.append(f"DEGRADED SCAN: LLM second-opinion ERROR ({llm_error}). Decision reflects static rules only.")
                    break

        bundle = ""
        file_texts.clear()

        decision, static_risk, llm_risk, decision_notes = resolve(
            static_findings,
            llm_findings,
            llm_available,
            analysis_incomplete=analysis_incomplete,
            llm_status=llm_status,
        )
        notes.extend(decision_notes)
        all_findings = self._merge_findings(static_findings, llm_findings)
        bound_findings = self._bind_finding_decisions(all_findings, decision)
        result = ReviewResult(
            decision=decision,
            findings=bound_findings,
            static_risk=static_risk,
            llm_risk=llm_risk,
            llm_available=llm_available,
            iterations=iterations,
            review_id=rid,
            notes=notes,
            llm_status=llm_status,
            llm_error=llm_error,
        )
        self._save(result)
        return result

    @staticmethod
    def _bind_finding_decisions(findings: list[Finding], overall_decision: Decision) -> list[Finding]:
        bound: list[Finding] = []
        for f in findings:
            is_blocking_high = (
                f.severity == Severity.HIGH
                and f.source.startswith("deterministic")
                and ((f.tier == 1 and f.confidence >= 0.85) or (f.tier == 2 and not f.is_test_path and f.confidence >= 0.75))
            )
            if overall_decision == Decision.REJECTED:
                f_decision = "REJECTED" if is_blocking_high else ("APPROVED_WITH_WARNINGS" if f.severity == Severity.LOW else "REVIEW_REQUIRED")
            elif overall_decision in (Decision.REVIEW_REQUIRED, Decision.DEGRADED_REVIEW_REQUIRED):
                f_decision = "REVIEW_REQUIRED" if f.severity != Severity.LOW else "APPROVED_WITH_WARNINGS"
            elif overall_decision == Decision.APPROVED_WITH_WARNINGS:
                f_decision = "APPROVED_WITH_WARNINGS" if f.severity == Severity.LOW else "APPROVED"
            else:
                f_decision = "APPROVED"
            bound.append(
                Finding(
                    file=f.file,
                    line=f.line,
                    finding=f.finding,
                    severity=f.severity,
                    evidence=f.evidence,
                    recommendation=f.recommendation,
                    source=f.source,
                    confidence=f.confidence,
                    decision=f_decision,
                    tier=f.tier,
                    is_test_path=f.is_test_path,
                    entropy=f.entropy,
                    rule_id=f.rule_id,
                )
            )
        return bound

    def _provide_context(
        self,
        questions: list[str],
        files: list[str],
        base_dir: Path | None = None,
        file_texts: dict[str, str] | None = None,
    ) -> str:
        # Purposeful bounded context retrieval: only return small, deduplicated slices, no tool execution.
        text: list[str] = []
        seen_slices: set[tuple[str, int, int]] = set()
        total_len = 0

        for file in files:
            p = Path(file)
            rel_file = file
            if base_dir:
                try:
                    rel_file = p.resolve().relative_to(base_dir).as_posix()
                except ValueError:
                    rel_file = file
            source = file_texts.get(rel_file) if file_texts is not None else None
            if source is None:
                if _is_link_or_junction(p) or not p.is_file():
                    continue
                source = p.read_text(encoding="utf-8", errors="replace")
            lines = source.splitlines()

            for q in questions:
                keywords = extract_context_keywords(q)
                if not keywords:
                    continue
                # Prioritize function/class definitions matching requested keywords.
                def_hits: list[int] = []
                other_hits: list[int] = []
                for i, line in enumerate(lines):
                    lowered = line.lower()
                    if any(k in lowered for k in keywords):
                        stripped = lowered.lstrip()
                        if stripped.startswith(("def ", "async def ", "class ")):
                            def_hits.append(i)
                        else:
                            other_hits.append(i)
                hits = (def_hits + other_hits)[:3]
                for i in hits:
                    lo, hi = max(0, i - 2), min(len(lines), i + 3)
                    slice_key = (rel_file, lo, hi)
                    if slice_key in seen_slices:
                        continue
                    seen_slices.add(slice_key)
                    snippet = sanitize_source_for_prompt("\n".join(lines[lo:hi]))
                    chunk = f"{_sanitize_label(rel_file)}:{lo+1}-{hi}\n{snippet}"
                    if total_len + len(chunk) > 6000:
                        return "\n\n".join(text)[:6000]
                    text.append(chunk)
                    total_len += len(chunk) + 2
        return "\n\n".join(text)[:6000]

    @staticmethod
    def _merge_findings(static: list[Finding], llm: list[Finding]) -> list[Finding]:
        unique: dict[tuple[str, int, str], Finding] = {}
        for f in [*static, *llm]:
            key = (f.file, f.line, f.finding.lower())
            existing = unique.get(key)
            if existing is None or f.confidence > existing.confidence:
                unique[key] = f
        return list(unique.values())

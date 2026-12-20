from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

from .models import Decision, Finding, LLMStatus, ReviewResult, Severity

_DB_WRITE_LOCK = threading.Lock()


def open_wal_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


class ReviewStorage:
    """Thread-safe SQLite WAL persistence with BEGIN IMMEDIATE write serialization."""

    def __init__(self, db_path: str = "review_history.db") -> None:
        self.db_path = db_path
        self._init_schema()

    def _init_schema(self) -> None:
        with _DB_WRITE_LOCK:
            with open_wal_connection(self.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("CREATE TABLE IF NOT EXISTS reviews (review_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
                    conn.execute(
                        "CREATE TABLE IF NOT EXISTS file_static_cache "
                        "(file_hash TEXT NOT NULL, analyzer_version TEXT NOT NULL, payload TEXT NOT NULL, "
                        "PRIMARY KEY (file_hash, analyzer_version))"
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS review_history (
                            review_id TEXT PRIMARY KEY,
                            target TEXT NOT NULL,
                            git_ref TEXT,
                            created_at INTEGER NOT NULL,
                            decision TEXT NOT NULL,
                            static_risk TEXT NOT NULL,
                            llm_risk TEXT NOT NULL,
                            high_count INTEGER NOT NULL,
                            medium_count INTEGER NOT NULL,
                            low_count INTEGER NOT NULL,
                            file_count INTEGER NOT NULL,
                            payload TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def save_review(
        self,
        result: ReviewResult,
        target: str = "local",
        git_ref: str | None = None,
        file_count: int = 0,
    ) -> None:
        payload_json = json.dumps(result.as_dict())
        high_c = sum(1 for f in result.findings if f.severity == Severity.HIGH)
        med_c = sum(1 for f in result.findings if f.severity == Severity.MEDIUM)
        low_c = sum(1 for f in result.findings if f.severity == Severity.LOW)
        now = int(time.time())

        with _DB_WRITE_LOCK:
            with open_wal_connection(self.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "INSERT OR REPLACE INTO reviews(review_id, payload) VALUES (?, ?)",
                        (result.review_id, payload_json),
                    )
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO review_history(
                            review_id, target, git_ref, created_at, decision,
                            static_risk, llm_risk, high_count, medium_count, low_count,
                            file_count, payload
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.review_id,
                            target,
                            git_ref,
                            now,
                            result.decision.value,
                            result.static_risk.value,
                            result.llm_risk.value,
                            high_c,
                            med_c,
                            low_c,
                            file_count,
                            payload_json,
                        ),
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def get_review_result(self, review_id: str) -> tuple[ReviewResult, dict[str, Any]] | None:
        with open_wal_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT target, git_ref, created_at, file_count, payload FROM review_history WHERE review_id = ?",
                (review_id,),
            ).fetchone()
            if row:
                target, git_ref, created_at, file_count, payload_str = row
                meta = {"target": target, "git_ref": git_ref, "created_at": created_at, "file_count": file_count}
            else:
                legacy = conn.execute("SELECT payload FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
                if not legacy:
                    return None
                payload_str = legacy[0]
                meta = {"target": "local", "git_ref": None, "created_at": 0, "file_count": 0}

        try:
            data = json.loads(payload_str)
            raw_status = data.get("llm_status")
            if raw_status:
                llm_status = LLMStatus(raw_status)
            else:
                llm_status = LLMStatus.COMPLETED if data["llm_available"] else LLMStatus.ERROR
            res = ReviewResult(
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
                cached=bool(data.get("cached", False)),
                notes=data["notes"],
                llm_status=llm_status,
                llm_error=data.get("llm_error"),
            )
            return res, meta
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            return None

    def list_reviews(
        self,
        limit: int = 50,
        offset: int = 0,
        decision: str | None = None,
        target: str | None = None,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision.upper())
        if target:
            clauses.append("target LIKE ?")
            params.append(f"%{target}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with open_wal_connection(self.db_path) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM review_history {where}", params).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT review_id, target, git_ref, created_at, decision,
                       static_risk, llm_risk, high_count, medium_count, low_count, file_count
                FROM review_history {where}
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

        items = [
            {
                "review_id": r[0],
                "target": r[1],
                "git_ref": r[2],
                "created_at": r[3],
                "decision": r[4],
                "static_risk": r[5],
                "llm_risk": r[6],
                "counts": {"high": r[7], "medium": r[8], "low": r[9]},
                "file_count": r[10],
            }
            for r in rows
        ]
        return {"total": total, "items": items}

    def compare_reviews(self, base_id: str, head_id: str) -> dict[str, Any] | None:
        base_loaded = self.get_review_result(base_id)
        head_loaded = self.get_review_result(head_id)
        if not base_loaded or not head_loaded:
            return None
        base_res, _ = base_loaded
        head_res, _ = head_loaded

        def _fp(f: Finding) -> tuple[str, str, str]:
            return (f.file.replace("\\", "/"), f.finding.lower(), f.severity.value)

        base_map = {_fp(f): f.as_dict() for f in base_res.findings}
        head_map = {_fp(f): f.as_dict() for f in head_res.findings}

        added = [v for k, v in head_map.items() if k not in base_map]
        fixed = [v for k, v in base_map.items() if k not in head_map]
        persistent = [v for k, v in head_map.items() if k in base_map]

        return {
            "base_id": base_id,
            "head_id": head_id,
            "added": added,
            "fixed": fixed,
            "persistent": persistent,
            "decision_delta": {"from": base_res.decision.value, "to": head_res.decision.value},
        }

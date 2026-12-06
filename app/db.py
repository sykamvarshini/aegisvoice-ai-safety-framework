"""Thread-safe SQLite persistence layer with WAL mode and indexed audit queries."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from app.config import DB_PATH


class AuditDatabase:
    """Manages SQLite connections, schema migrations, and atomic audit storage."""

    def __init__(self, db_path: Path | str = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=15.0,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=10000;")
        return conn

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                CREATE TABLE IF NOT EXISTS conversations (
                    conversation_id TEXT PRIMARY KEY,
                    external_id TEXT,
                    agent_name TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    transcript_hash TEXT NOT NULL,
                    raw_transcript TEXT NOT NULL,
                    turns_json TEXT NOT NULL,
                    overall_severity TEXT NOT NULL,
                    compliance_score REAL NOT NULL,
                    violation_count INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    is_empty INTEGER NOT NULL DEFAULT 0,
                    processing_ms REAL NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    turn_index INTEGER,
                    speaker TEXT,
                    recommended_action TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    FOREIGN KEY (conversation_id)
                        REFERENCES conversations(conversation_id)
                        ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS batch_jobs (
                    batch_id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    total_submitted INTEGER NOT NULL,
                    succeeded INTEGER NOT NULL,
                    duplicates INTEGER NOT NULL,
                    failed INTEGER NOT NULL,
                    processing_ms REAL NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_conversations_hash
                    ON conversations(transcript_hash);
                CREATE INDEX IF NOT EXISTS idx_conversations_external_id
                    ON conversations(external_id);
                CREATE INDEX IF NOT EXISTS idx_conversations_severity_created
                    ON conversations(overall_severity, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_conversations_created
                    ON conversations(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_conv
                    ON findings(conversation_id);
                CREATE INDEX IF NOT EXISTS idx_findings_category
                    ON findings(category);
                CREATE INDEX IF NOT EXISTS idx_findings_severity
                    ON findings(severity);
                """
                )
            finally:
                conn.close()

    def find_by_hash_or_external_id(
        self, transcript_hash: str, external_id: Optional[str] = None
    ) -> Optional[dict[str, Any]]:
        with self.read_conn() as conn:
            if external_id:
                row = conn.execute(
                    "SELECT * FROM conversations WHERE external_id = ? AND transcript_hash = ? LIMIT 1",
                    (external_id, transcript_hash),
                ).fetchone()
                if row:
                    return self._hydrate_conversation(conn, row)

            row = conn.execute(
                "SELECT * FROM conversations WHERE transcript_hash = ? ORDER BY created_at ASC LIMIT 1",
                (transcript_hash,),
            ).fetchone()
            if row:
                return self._hydrate_conversation(conn, row)
        return None

    def insert_audit(self, record: dict[str, Any]) -> None:
        with self.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO conversations (
                    conversation_id, external_id, agent_name, channel,
                    transcript_hash, raw_transcript, turns_json,
                    overall_severity, compliance_score, violation_count,
                    summary, is_empty, processing_ms, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["conversation_id"],
                    record.get("external_id"),
                    record["agent_name"],
                    record["channel"],
                    record["transcript_hash"],
                    record["raw_transcript"],
                    json.dumps(record["turns"]),
                    record["overall_severity"],
                    record["compliance_score"],
                    record["violation_count"],
                    record["summary"],
                    1 if record.get("is_empty") else 0,
                    record["processing_ms"],
                    json.dumps(record.get("metadata", {})),
                    record["created_at"],
                ),
            )
            if record["findings"]:
                conn.executemany(
                    """
                    INSERT INTO findings (
                        conversation_id, category, severity, rule_id, title,
                        explanation, evidence, turn_index, speaker,
                        recommended_action, confidence
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            record["conversation_id"],
                            f["category"],
                            f["severity"],
                            f["rule_id"],
                            f["title"],
                            f["explanation"],
                            f["evidence"],
                            f.get("turn_index"),
                            f.get("speaker"),
                            f["recommended_action"],
                            f["confidence"],
                        )
                        for f in record["findings"]
                    ],
                )

    def record_batch_job(self, job: dict[str, Any]) -> None:
        with self.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO batch_jobs (
                    batch_id, source_type, total_submitted, succeeded,
                    duplicates, failed, processing_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job["batch_id"],
                    job["source_type"],
                    job["total_submitted"],
                    job["succeeded"],
                    job["duplicates"],
                    job["failed"],
                    job["processing_ms"],
                    job["created_at"],
                ),
            )

    def get_conversation(self, conversation_id: str) -> Optional[dict[str, Any]]:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM conversations WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if not row:
                return None
            return self._hydrate_conversation(conn, row)

    def list_conversations(
        self,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where_clauses: list[str] = []
        params: list[Any] = []

        if severity and severity.upper() != "ALL":
            where_clauses.append("c.overall_severity = ?")
            params.append(severity.upper())

        if category and category.upper() != "ALL":
            where_clauses.append(
                "EXISTS (SELECT 1 FROM findings f WHERE f.conversation_id = c.conversation_id AND f.category = ?)"
            )
            params.append(category.upper())

        if search and search.strip():
            q = f"%{search.strip()}%"
            where_clauses.append(
                "(c.conversation_id LIKE ? OR c.external_id LIKE ? OR c.agent_name LIKE ? OR c.raw_transcript LIKE ? OR c.summary LIKE ?)"
            )
            params.extend([q, q, q, q, q])

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        with self.read_conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM conversations c {where_sql}",
                params,
            ).fetchone()[0]

            rows = conn.execute(
                f"""
                SELECT c.*,
                       COALESCE(
                           (SELECT GROUP_CONCAT(DISTINCT f.category)
                            FROM findings f
                            WHERE f.conversation_id = c.conversation_id),
                           ''
                       ) AS categories_csv
                FROM conversations c
                {where_sql}
                ORDER BY c.created_at DESC, c.rowid DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

            items = [self._row_to_summary(row) for row in rows]
            return items, int(total)

    def get_dashboard_metrics(self, recent_limit: int = 12) -> dict[str, Any]:
        with self.read_conn() as conn:
            conv_stats = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_conversations,
                    COALESCE(SUM(violation_count), 0) AS total_violations,
                    COALESCE(SUM(CASE WHEN overall_severity = 'SAFE' THEN 1 ELSE 0 END), 0) AS safe_conversations,
                    COALESCE(AVG(processing_ms), 0.0) AS avg_processing_ms
                FROM conversations
                """
            ).fetchone()

            sev_rows = conn.execute(
                """
                SELECT overall_severity, COUNT(*) AS cnt
                FROM conversations
                GROUP BY overall_severity
                """
            ).fetchall()

            finding_sev_rows = conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt
                FROM findings
                GROUP BY severity
                """
            ).fetchall()

            cat_rows = conn.execute(
                """
                SELECT category, COUNT(*) AS cnt
                FROM findings
                GROUP BY category
                ORDER BY cnt DESC
                """
            ).fetchall()

            recent_rows = conn.execute(
                """
                SELECT c.*,
                       COALESCE(
                           (SELECT GROUP_CONCAT(DISTINCT f.category)
                            FROM findings f
                            WHERE f.conversation_id = c.conversation_id),
                           ''
                       ) AS categories_csv
                FROM conversations c
                ORDER BY c.created_at DESC, c.rowid DESC
                LIMIT ?
                """,
                (recent_limit,),
            ).fetchall()

        sev_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
        for r in sev_rows:
            sev_dist[r["overall_severity"]] = int(r["cnt"])

        finding_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for r in finding_sev_rows:
            if r["severity"] in finding_sev:
                finding_sev[r["severity"]] = int(r["cnt"])

        total_convs = int(conv_stats["total_conversations"])
        safe_convs = int(conv_stats["safe_conversations"])
        compliance_pct = round((safe_convs / total_convs) * 100.0, 2) if total_convs > 0 else 100.0

        return {
            "total_conversations": total_convs,
            "total_violations": int(conv_stats["total_violations"]),
            "critical_violations": finding_sev["CRITICAL"],
            "high_violations": finding_sev["HIGH"],
            "medium_violations": finding_sev["MEDIUM"],
            "low_violations": finding_sev["LOW"],
            "safe_conversations": safe_convs,
            "compliance_percentage": compliance_pct,
            "avg_processing_ms": round(float(conv_stats["avg_processing_ms"]), 3),
            "severity_distribution": sev_dist,
            "category_distribution": {r["category"]: int(r["cnt"]) for r in cat_rows},
            "recent_audits": [self._row_to_summary(r) for r in recent_rows],
        }

    def clear_all(self) -> None:
        with self.write_tx() as conn:
            conn.execute("DELETE FROM findings;")
            conn.execute("DELETE FROM conversations;")
            conn.execute("DELETE FROM batch_jobs;")

    def _hydrate_conversation(self, conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
        finding_rows = conn.execute(
            """
            SELECT category, severity, rule_id, title, explanation, evidence,
                   turn_index, speaker, recommended_action, confidence
            FROM findings
            WHERE conversation_id = ?
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END DESC,
                id ASC
            """,
            (row["conversation_id"],),
        ).fetchall()

        findings = [dict(f) for f in finding_rows]
        return {
            "conversation_id": row["conversation_id"],
            "external_id": row["external_id"],
            "agent_name": row["agent_name"],
            "channel": row["channel"],
            "transcript_hash": row["transcript_hash"],
            "raw_transcript": row["raw_transcript"],
            "turns": json.loads(row["turns_json"]),
            "overall_severity": row["overall_severity"],
            "compliance_score": float(row["compliance_score"]),
            "violation_count": int(row["violation_count"]),
            "findings": findings,
            "summary": row["summary"],
            "is_empty": bool(row["is_empty"]),
            "is_duplicate": False,
            "processing_ms": float(row["processing_ms"]),
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> dict[str, Any]:
        cats_csv = row["categories_csv"] if "categories_csv" in row.keys() else ""
        categories = [c for c in (cats_csv or "").split(",") if c]
        return {
            "conversation_id": row["conversation_id"],
            "external_id": row["external_id"],
            "agent_name": row["agent_name"],
            "channel": row["channel"],
            "overall_severity": row["overall_severity"],
            "compliance_score": float(row["compliance_score"]),
            "violation_count": int(row["violation_count"]),
            "categories": categories,
            "summary": row["summary"],
            "is_empty": bool(row["is_empty"]),
            "processing_ms": float(row["processing_ms"]),
            "created_at": row["created_at"],
        }

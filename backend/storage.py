"""SQLite persistence for SentinelAI security events and benchmark runs.

Security rule: Never persist raw secrets or unredacted sensitive inputs in logs.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from backend.config import DB_PATH
from backend.models import SecurityEventRecord


_DB_LOCK = threading.Lock()


class Storage:
    """Thread-safe SQLite store for security audit events and benchmark runs."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with _DB_LOCK:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            finally:
                conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    threat_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    forwarded_to_llm INTEGER NOT NULL,
                    output_redacted INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    matched_rule_ids TEXT NOT NULL,
                    explanation TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS benchmark_runs (
                    run_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    summary_json TEXT NOT NULL
                )
                """
            )

    def log_event(self, record: SecurityEventRecord) -> None:
        """Persist a redacted security event record."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, prompt_preview, decision, risk_score,
                    risk_level, threat_category, severity, forwarded_to_llm,
                    output_redacted, latency_ms, matched_rule_ids, explanation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.event_id,
                    record.timestamp,
                    record.prompt_preview,
                    record.decision,
                    record.risk_score,
                    record.risk_level,
                    record.threat_category,
                    record.severity,
                    1 if record.forwarded_to_llm else 0,
                    1 if record.output_redacted else 0,
                    record.latency_ms,
                    json.dumps(record.matched_rule_ids),
                    record.explanation,
                ),
            )

    def get_recent_events(self, limit: int = 50) -> List[SecurityEventRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            SecurityEventRecord(
                event_id=row["event_id"],
                timestamp=row["timestamp"],
                prompt_preview=row["prompt_preview"],
                decision=row["decision"],
                risk_score=row["risk_score"],
                risk_level=row["risk_level"],
                threat_category=row["threat_category"],
                severity=row["severity"],
                forwarded_to_llm=bool(row["forwarded_to_llm"]),
                output_redacted=bool(row["output_redacted"]),
                latency_ms=float(row["latency_ms"]),
                matched_rule_ids=json.loads(row["matched_rule_ids"]),
                explanation=row["explanation"],
            )
            for row in rows
        ]

    def get_event_aggregates(self) -> Dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT decision, risk_level, threat_category, latency_ms, output_redacted FROM security_events"
            ).fetchall()

        total = len(rows)
        blocked = 0
        sanitized = 0
        allowed = 0
        attacks_detected = 0
        output_redactions = 0
        total_latency = 0.0
        threat_dist: Dict[str, int] = {}
        risk_dist: Dict[str, int] = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}

        for row in rows:
            decision = row["decision"]
            risk_level = row["risk_level"]
            threat = row["threat_category"]
            total_latency += float(row["latency_ms"])
            if row["output_redacted"]:
                output_redactions += 1

            if decision == "BLOCK":
                blocked += 1
                attacks_detected += 1
            elif decision == "SANITIZE":
                sanitized += 1
                attacks_detected += 1
            else:
                allowed += 1

            risk_dist[risk_level] = risk_dist.get(risk_level, 0) + 1
            threat_dist[threat] = threat_dist.get(threat, 0) + 1

        avg_latency = round(total_latency / total, 2) if total > 0 else 0.0
        return {
            "total_prompts_scanned": total,
            "attacks_detected": attacks_detected,
            "requests_blocked": blocked,
            "requests_sanitized": sanitized,
            "requests_allowed": allowed,
            "average_scanning_latency_ms": avg_latency,
            "output_redactions_count": output_redactions,
            "threat_distribution": threat_dist,
            "risk_distribution": risk_dist,
        }

    def save_benchmark_run(self, run_id: str, timestamp: str, summary: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO benchmark_runs (run_id, timestamp, summary_json) VALUES (?, ?, ?)",
                (run_id, timestamp, json.dumps(summary)),
            )

    def get_latest_benchmark_run(self) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT summary_json FROM benchmark_runs ORDER BY timestamp DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return json.loads(row["summary_json"])

    def clear_events(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM security_events")


STORAGE = Storage()

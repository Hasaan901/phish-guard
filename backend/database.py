from __future__ import annotations

import json
import os
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(os.getenv("ANALYSIS_DB_PATH", Path(__file__).with_name("analysis_history.db")))


def init_db() -> None:
    with _connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                subject TEXT,
                sender TEXT,
                verdict TEXT NOT NULL,
                mail_type TEXT,
                confidence INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                phishing_score INTEGER,
                spam_score INTEGER,
                explanation TEXT,
                recommended_action TEXT,
                feedback_label TEXT,
                feedback_note TEXT,
                parsed_email_json TEXT NOT NULL DEFAULT '{}',
                raw_email_text TEXT,
                features_json TEXT NOT NULL,
                urls_json TEXT NOT NULL,
                result_json TEXT NOT NULL
            )
            """
        )
        _ensure_column(connection, "feedback_label", "TEXT")
        _ensure_column(connection, "feedback_note", "TEXT")
        _ensure_column(connection, "parsed_email_json", "TEXT NOT NULL DEFAULT '{}'")
        _ensure_column(connection, "raw_email_text", "TEXT")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS sender_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                value TEXT NOT NULL UNIQUE,
                rule_type TEXT NOT NULL CHECK(rule_type IN ('allow', 'block')),
                note TEXT
            )
            """
        )


def save_analysis(parsed: dict[str, Any], features: dict[str, Any], urls_checked: list[dict], result: dict) -> int:
    init_db()
    created_at = datetime.now(timezone.utc).isoformat()
    with _connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO analyses (
                created_at, subject, sender, verdict, mail_type, confidence, risk_score,
                phishing_score, spam_score, explanation, recommended_action,
                parsed_email_json, raw_email_text, features_json, urls_json, result_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                parsed.get("subject", ""),
                parsed.get("from", ""),
                result.get("verdict", "unknown"),
                result.get("mail_type", "unknown"),
                int(result.get("confidence", 0)),
                int(result.get("risk_score", 0)),
                _optional_int(result.get("phishing_score")),
                _optional_int(result.get("spam_score")),
                result.get("explanation", ""),
                result.get("recommended_action", ""),
                json.dumps(_stored_email(parsed), ensure_ascii=False),
                parsed.get("raw_email_text"),
                json.dumps(features, ensure_ascii=False),
                json.dumps(urls_checked, ensure_ascii=False),
                json.dumps(result, ensure_ascii=False),
            ),
        )
        return int(cursor.lastrowid)


def list_analyses(limit: int = 20, query: str = "", verdict: str = "", mail_type: str = "") -> list[dict[str, Any]]:
    init_db()
    limit = max(1, min(limit, 100))
    filters: list[str] = []
    params: list[Any] = []
    if query:
        filters.append("(subject LIKE ? OR sender LIKE ? OR raw_email_text LIKE ?)")
        term = f"%{query}%"
        params.extend([term, term, term])
    if verdict:
        filters.append("verdict = ?")
        params.append(verdict)
    if mail_type:
        filters.append("mail_type = ?")
        params.append(mail_type)
    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    with _connect() as connection:
        rows = connection.execute(
            f"""
            SELECT id, created_at, subject, sender, verdict, mail_type, confidence, risk_score, feedback_label
            FROM analyses
            {where_clause}
            ORDER BY id DESC
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis(analysis_id: int) -> dict[str, Any] | None:
    init_db()
    with _connect() as connection:
        row = connection.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["email"] = json.loads(item.pop("parsed_email_json", "{}") or "{}")
    item["features"] = json.loads(item.pop("features_json"))
    item["urls_checked"] = json.loads(item.pop("urls_json"))
    item["result"] = json.loads(item.pop("result_json"))
    return item


def dashboard_stats() -> dict[str, Any]:
    init_db()
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT verdict, mail_type, sender, risk_score, created_at
            FROM analyses
            ORDER BY id DESC
            """
        ).fetchall()
    items = [dict(row) for row in rows]
    verdict_counts = Counter(item["verdict"] for item in items)
    mail_type_counts = Counter(item["mail_type"] or "unknown" for item in items)
    risky_senders = Counter(
        item["sender"] or "Unknown sender"
        for item in items
        if item["verdict"] in {"phishing", "spam", "suspicious"}
    )
    recent = items[:8]
    total = len(items)
    high_risk = sum(1 for item in items if int(item["risk_score"] or 0) >= 60)
    return {
        "total": total,
        "high_risk": high_risk,
        "verdict_counts": dict(verdict_counts),
        "mail_type_counts": dict(mail_type_counts),
        "risky_senders": [
            {"sender": sender, "count": count}
            for sender, count in risky_senders.most_common(6)
        ],
        "recent": recent,
    }


def update_feedback(analysis_id: int, label: str, note: str = "") -> dict[str, Any] | None:
    init_db()
    allowed = {"correct", "wrong", "needs_review"}
    if label not in allowed:
        raise ValueError("Feedback label must be correct, wrong, or needs_review.")
    with _connect() as connection:
        cursor = connection.execute(
            """
            UPDATE analyses
            SET feedback_label = ?, feedback_note = ?
            WHERE id = ?
            """,
            (label, note, analysis_id),
        )
    if cursor.rowcount == 0:
        return None
    return get_analysis(analysis_id)


def list_sender_rules() -> list[dict[str, Any]]:
    init_db()
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT id, created_at, value, rule_type, note
            FROM sender_rules
            ORDER BY id DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def save_sender_rule(value: str, rule_type: str, note: str = "") -> dict[str, Any]:
    init_db()
    normalized_value = value.strip().lower()
    if not normalized_value:
        raise ValueError("Sender or domain value is required.")
    if rule_type not in {"allow", "block"}:
        raise ValueError("Rule type must be allow or block.")
    created_at = datetime.now(timezone.utc).isoformat()
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO sender_rules (created_at, value, rule_type, note)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(value) DO UPDATE SET
                rule_type = excluded.rule_type,
                note = excluded.note
            """,
            (created_at, normalized_value, rule_type, note),
        )
    return {"value": normalized_value, "rule_type": rule_type, "note": note}


def delete_sender_rule(rule_id: int) -> bool:
    init_db()
    with _connect() as connection:
        cursor = connection.execute("DELETE FROM sender_rules WHERE id = ?", (rule_id,))
    return cursor.rowcount > 0


def match_sender_rule(sender_email: str, sender_domain: str) -> dict[str, Any] | None:
    init_db()
    sender_email = (sender_email or "").lower()
    sender_domain = (sender_domain or "").lower()
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT id, value, rule_type, note
            FROM sender_rules
            ORDER BY LENGTH(value) DESC
            """
        ).fetchall()
    for row in rows:
        item = dict(row)
        value = item["value"]
        if value == sender_email or value == sender_domain or sender_email.endswith(f"@{value}"):
            return item
    return None


def csv_rows() -> list[dict[str, Any]]:
    return list_analyses(limit=100)


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _ensure_column(connection: sqlite3.Connection, name: str, definition: str) -> None:
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(analyses)").fetchall()
    }
    if name not in columns:
        connection.execute(f"ALTER TABLE analyses ADD COLUMN {name} {definition}")


def _stored_email(parsed: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in parsed.items()
        if key != "raw_email_text"
    }

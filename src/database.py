"""Optional local SQLite scan history manager for PhishGuard.

Privacy-by-design rules:
- Stores ONLY non-sensitive scan metadata (Scan ID, timestamp, scan type,
  scores, classification, and indicator names).
- Does NOT store full email bodies, credentials, raw headers, or PII by default.
- Uses strictly parameterized SQL queries to prevent SQL injection.
- Sanitizes CSV exports against spreadsheet formula injection (CWE-1236).
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "scan_history.db"

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scan_history (
    scan_id TEXT PRIMARY KEY,
    scanned_at_utc TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    heuristic_score INTEGER NOT NULL,
    ml_probability REAL,
    classification TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    indicator_count INTEGER NOT NULL,
    target_summary TEXT NOT NULL
);
"""


class ScanHistoryDB:
    """Manages optional local SQLite persistence for PhishGuard scan history."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(_CREATE_TABLE_SQL)
            conn.commit()

    def save_scan(
        self,
        scan_id: str,
        scanned_at_utc: str,
        scan_type: str,
        risk_score: int,
        heuristic_score: int,
        ml_probability: float | None,
        classification: str,
        indicators: list[str],
        target_summary: str = "Redacted",
    ) -> None:
        clean_indicators = [str(ind).strip() for ind in indicators if str(ind).strip()]
        safe_summary = (target_summary or "Redacted").strip()[:120]

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_history (
                    scan_id,
                    scanned_at_utc,
                    scan_type,
                    risk_score,
                    heuristic_score,
                    ml_probability,
                    classification,
                    indicators_json,
                    indicator_count,
                    target_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    scanned_at_utc,
                    scan_type,
                    int(max(0, min(100, risk_score))),
                    int(max(0, min(100, heuristic_score))),
                    None if ml_probability is None else round(float(ml_probability), 4),
                    classification,
                    json.dumps(clean_indicators),
                    len(clean_indicators),
                    safe_summary,
                ),
            )
            conn.commit()

    def get_scans(
        self,
        search_query: str = "",
        risk_filter: str = "All",
        scan_type_filter: str = "All",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if risk_filter and risk_filter != "All":
            clauses.append("classification = ?")
            params.append(risk_filter)

        if scan_type_filter and scan_type_filter != "All":
            clauses.append("scan_type = ?")
            params.append(scan_type_filter)

        if search_query and search_query.strip():
            pattern = f"%{search_query.strip()}%"
            clauses.append(
                "(scan_id LIKE ? OR scan_type LIKE ? OR classification LIKE ? "
                "OR indicators_json LIKE ? OR target_summary LIKE ?)"
            )
            params.extend([pattern, pattern, pattern, pattern, pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT *
            FROM scan_history
            {where_sql}
            ORDER BY scanned_at_utc DESC
            LIMIT ?
        """
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["indicators"] = json.loads(item["indicators_json"])
            except json.JSONDecodeError:
                item["indicators"] = []
            results.append(item)
        return results

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE scan_id = ?", (scan_id,)
            )
            conn.commit()
            return cursor.rowcount > 0

    def clear_all_scans(self) -> int:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scan_history")
            conn.commit()
            return int(cursor.rowcount)

    def get_dashboard_stats(self) -> dict[str, Any]:
        all_scans = self.get_scans(limit=5000)
        email_scans = [s for s in all_scans if s["scan_type"] != "URL Scan"]
        url_scans = [s for s in all_scans if s["scan_type"] == "URL Scan"]

        total_emails = len(email_scans)
        high_risk = sum(1 for s in email_scans if s["classification"] == "High Risk")
        suspicious = sum(1 for s in email_scans if s["classification"] == "Suspicious")
        low_risk = sum(1 for s in email_scans if s["classification"] == "Low Risk")

        phishing_rate = (
            round((high_risk / total_emails) * 100.0, 1) if total_emails > 0 else 0.0
        )

        indicator_counter: Counter[str] = Counter()
        for s in all_scans:
            for ind in s.get("indicators", []):
                indicator_counter[ind] += 1

        return {
            "total_scans": len(all_scans),
            "total_emails_analyzed": total_emails,
            "total_urls_analyzed": len(url_scans),
            "high_risk_count": high_risk,
            "suspicious_count": suspicious,
            "low_risk_count": low_risk,
            "phishing_detection_rate": phishing_rate,
            "distribution": {
                "Low Risk": low_risk,
                "Suspicious": suspicious,
                "High Risk": high_risk,
            },
            "top_indicators": indicator_counter.most_common(10),
            "recent_scans": all_scans[:8],
        }


def _sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) in CSV exports."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_scans_to_csv(scans: list[dict[str, Any]]) -> str:
    output = io.StringIO()
    fieldnames = [
        "scan_id",
        "scanned_at_utc",
        "scan_type",
        "classification",
        "risk_score",
        "heuristic_score",
        "ml_probability",
        "indicator_count",
        "detected_indicators",
        "target_summary",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for scan in scans:
        indicators_list = scan.get("indicators", [])
        writer.writerow(
            {
                "scan_id": _sanitize_csv_cell(scan.get("scan_id", "")),
                "scanned_at_utc": _sanitize_csv_cell(scan.get("scanned_at_utc", "")),
                "scan_type": _sanitize_csv_cell(scan.get("scan_type", "")),
                "classification": _sanitize_csv_cell(scan.get("classification", "")),
                "risk_score": scan.get("risk_score", 0),
                "heuristic_score": scan.get("heuristic_score", 0),
                "ml_probability": (
                    f"{scan['ml_probability'] * 100:.1f}%"
                    if scan.get("ml_probability") is not None
                    else "N/A"
                ),
                "indicator_count": scan.get("indicator_count", 0),
                "detected_indicators": _sanitize_csv_cell("; ".join(indicators_list)),
                "target_summary": _sanitize_csv_cell(scan.get("target_summary", "Redacted")),
            }
        )
    return output.getvalue()

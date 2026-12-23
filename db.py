import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Gunakan /tmp saat berjalan di Vercel atau jika folder aplikasi bersifat read-only
if os.environ.get("VERCEL") or not os.access(BASE_DIR, os.W_OK):
    DB_NAME = "/tmp/scanner_audit.db"
else:
    DB_NAME = os.path.join(BASE_DIR, "scanner_audit.db")

WIB = timezone(timedelta(hours=7))


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                status_code INTEGER DEFAULT 0,
                score INTEGER DEFAULT 0,
                grade TEXT DEFAULT 'F',
                findings_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                owner_id TEXT DEFAULT '',
                is_private INTEGER DEFAULT 1
            )
            """
        )

        # Migrasi otomatis jika memakai file SQLite lokal versi lama
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(reports)").fetchall()
        }
        if "owner_id" not in existing_cols:
            conn.execute("ALTER TABLE reports ADD COLUMN owner_id TEXT DEFAULT ''")
        if "is_private" not in existing_cols:
            conn.execute("ALTER TABLE reports ADD COLUMN is_private INTEGER DEFAULT 1")

        conn.commit()
    finally:
        conn.close()


def save_report(
    target_url,
    status_code,
    score,
    grade,
    findings,
    owner_id="",
    is_private=1,
):
    init_db()
    scanned_at = datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S")
    findings_json = json.dumps(findings or [], ensure_ascii=False)

    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO reports (
                target_url, status_code, score, grade,
                findings_json, scanned_at, owner_id, is_private
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(target_url),
                int(status_code or 0),
                int(score or 0),
                str(grade or "F"),
                findings_json,
                scanned_at,
                str(owner_id or ""),
                1 if is_private else 0,
            ),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_visible_reports(owner_id="", limit=25):
    """Hanya menampilkan riwayat milik sesi browser saat ini (tanpa riwayat publik)."""
    init_db()
    if not owner_id:
        return []

    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT id, target_url, status_code, score, grade, scanned_at, owner_id, is_private
            FROM reports
            WHERE owner_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (str(owner_id), int(limit)),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_report_by_id(report_id):
    init_db()
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT id, target_url, status_code, score, grade,
                   findings_json, scanned_at, owner_id, is_private
            FROM reports
            WHERE id = ?
            """,
            (int(report_id),),
        ).fetchone()
        if not row:
            return None

        report = dict(row)
        try:
            report["findings"] = json.loads(report.get("findings_json") or "[]")
        except (TypeError, ValueError):
            report["findings"] = []
        return report
    finally:
        conn.close()


def delete_report(report_id, owner_id=""):
    """Menghapus laporan hanya jika sesuai dengan pemilik sesi."""
    init_db()
    if not owner_id:
        return False

    conn = get_connection()
    try:
        cur = conn.execute(
            "DELETE FROM reports WHERE id = ? AND owner_id = ?",
            (int(report_id), str(owner_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()

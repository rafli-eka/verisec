import os
import sqlite3
import json
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Otomatis pakai /tmp saat berjalan di Vercel (karena folder proyek Vercel read-only)
if os.environ.get("VERCEL"):
    DB_NAME = "/tmp/scanner_audit.db"
else:
    DB_NAME = os.path.join(BASE_DIR, "scanner_audit.db")


def get_db_connection():
    conn = sqlite3.connect(DB_NAME, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.OperationalError:
        pass
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            status_code INTEGER,
            score INTEGER NOT NULL,
            grade TEXT NOT NULL,
            findings_json TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            owner_id TEXT DEFAULT '',
            is_private INTEGER DEFAULT 0
        )
    """)

    # Migrasi aman untuk database lama agar data sebelumnya tetap utuh
    existing_cols = {
        row["name"] for row in cursor.execute("PRAGMA table_info(scan_reports)").fetchall()
    }
    if "owner_id" not in existing_cols:
        cursor.execute("ALTER TABLE scan_reports ADD COLUMN owner_id TEXT DEFAULT ''")
    if "is_private" not in existing_cols:
        cursor.execute("ALTER TABLE scan_reports ADD COLUMN is_private INTEGER DEFAULT 0")

    conn.commit()
    conn.close()


def save_report(target_url, status_code, score, grade, findings, owner_id="", is_private=False):
    conn = get_db_connection()
    cursor = conn.cursor()
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        INSERT INTO scan_reports (
            target_url, status_code, score, grade, findings_json, scanned_at, owner_id, is_private
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        target_url,
        status_code,
        score,
        grade,
        json.dumps(findings),
        scanned_at,
        owner_id,
        1 if is_private else 0
    ))
    report_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return report_id


def get_visible_reports(owner_id="", limit=50):
    """Mengambil laporan publik + laporan private milik sesi pengguna saat ini."""
    conn = get_db_connection()
    reports = conn.execute(
        """
        SELECT * FROM scan_reports
        WHERE COALESCE(is_private, 0) = 0 OR owner_id = ?
        ORDER BY id DESC LIMIT ?
        """,
        (owner_id, limit)
    ).fetchall()
    conn.close()
    return reports


def get_report_by_id(report_id):
    conn = get_db_connection()
    report = conn.execute(
        "SELECT * FROM scan_reports WHERE id = ?",
        (report_id,)
    ).fetchone()
    conn.close()
    if report:
        report_dict = dict(report)
        report_dict["findings"] = json.loads(report_dict["findings_json"])
        report_dict["owner_id"] = report_dict.get("owner_id") or ""
        report_dict["is_private"] = int(report_dict.get("is_private") or 0)
        return report_dict
    return None


def delete_report_if_owner(report_id, owner_id):
    """Menghapus laporan hanya jika milik sesi pengguna yang sedang aktif."""
    if not owner_id:
        return False
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "DELETE FROM scan_reports WHERE id = ? AND owner_id = ?",
        (report_id, owner_id)
    )
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted

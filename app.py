import csv
import io
import json
import os
import secrets
import time
from collections import defaultdict

from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

import scanner
from db import (
    delete_report,
    get_report_by_id,
    get_visible_reports,
    init_db,
    save_report,
)
from metadata import updates_bp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)

# Daftarkan Blueprint Info Update & Metodologi
app.register_blueprint(updates_bp)

# Konfigurasi Lingkungan (Lokal & Vercel)
DEBUG_MODE = os.environ.get("FLASK_DEBUG", "0") == "1"
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
IS_VERCEL = bool(os.environ.get("VERCEL"))

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_VERCEL,
)

if TRUST_PROXY or IS_VERCEL:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Inisialisasi tabel SQLite sejak startup (termasuk cold start serverless Vercel)
init_db()

# Rate limiter sederhana per IP (maksimal 15 scan per 60 detik)
RATE_LIMIT_MAX = 15
RATE_LIMIT_WINDOW = 60
_rate_buckets = defaultdict(list)


def _get_client_ip():
    if TRUST_PROXY or IS_VERCEL:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _is_rate_limited(ip_addr):
    now = time.time()
    recent = [ts for ts in _rate_buckets[ip_addr] if now - ts < RATE_LIMIT_WINDOW]
    _rate_buckets[ip_addr] = recent
    if len(recent) >= RATE_LIMIT_MAX:
        return True
    recent.append(now)
    return False


def _sanitize_csv_cell(value):
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _verify_csrf():
    sent_token = request.form.get("csrf_token", "")
    saved_token = session.get("csrf_token", "")
    return bool(sent_token and saved_token and secrets.compare_digest(sent_token, saved_token))


def _can_access_report(report, owner_id):
    if not report:
        return False
    # Semua laporan privat hanya bisa dibuka pemilik sesi
    if report.get("is_private", 1):
        return bool(owner_id and report.get("owner_id") == owner_id)
    return True


def _execute_scan(target_url):
    """Memanggil fungsi pemindaian dari scanner.py secara otomatis."""
    candidate_names = (
        "scan_website",
        "scan_url",
        "run_scan",
        "audit_website",
        "audit_url",
        "scan_target",
        "scan",
    )
    scan_fn = None
    for name in candidate_names:
        fn = getattr(scanner, name, None)
        if callable(fn):
            scan_fn = fn
            break

    if scan_fn is None:
        raise RuntimeError(
            "Fungsi scanner tidak ditemukan di scanner.py. "
            "Pastikan tersedia fungsi scan_website / scan_url / run_scan."
        )

    result = scan_fn(target_url)

    # Antisipasi jika scanner.py mengembalikan tuple (result, error)
    if isinstance(result, tuple):
        if len(result) >= 2 and result[1]:
            raise ValueError(str(result[1]))
        result = result[0]

    if not isinstance(result, dict):
        raise ValueError("Format hasil dari scanner.py tidak valid.")

    if result.get("error"):
        raise ValueError(str(result["error"]))

    return {
        "target_url": result.get("target_url") or result.get("url") or target_url,
        "status_code": int(result.get("status_code") or 0),
        "score": int(result.get("score") or 0),
        "grade": str(result.get("grade") or "F"),
        "findings": list(result.get("findings") or []),
    }


@app.before_request
def ensure_session_identity():
    if "owner_id" not in session:
        session["owner_id"] = secrets.token_hex(16)
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)


@app.context_processor
def inject_security_context():
    return {
        "csrf_token": session.get("csrf_token", ""),
        "current_owner_id": session.get("owner_id", ""),
    }


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: https:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';",
    )
    if request.is_secure or IS_VERCEL:
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    return response


@app.route("/")
def index():
    init_db()
    owner_id = session.get("owner_id", "")
    reports = get_visible_reports(owner_id=owner_id, limit=25)
    return render_template("index.html", reports=reports)


@app.route("/scan", methods=["POST"])
def scan():
    if not _verify_csrf():
        flash("Sesi formulir tidak valid atau kedaluwarsa. Silakan muat ulang halaman.", "error")
        return redirect(url_for("index"))

    # Honeypot anti-bot
    if request.form.get("website_confirm", "").strip():
        flash("Permintaan ditolak oleh proteksi anti-bot.", "error")
        return redirect(url_for("index"))

    if not request.form.get("consent_agree"):
        flash("Centang persetujuan audit pasif terlebih dahulu sebelum memindai.", "error")
        return redirect(url_for("index"))

    if _is_rate_limited(_get_client_ip()):
        flash("Terlalu banyak permintaan pemindaian. Tunggu 1 menit lalu coba lagi.", "error")
        return redirect(url_for("index"))

    target_url = request.form.get("target_url", "").strip()
    if not target_url:
        flash("Masukkan alamat URL atau domain target terlebih dahulu.", "error")
        return redirect(url_for("index"))

    try:
        result = _execute_scan(target_url)
    except ValueError as err:
        flash(str(err), "error")
        return redirect(url_for("index"))
    except Exception as err:
        flash(f"Gagal memindai target: {err}", "error")
        return redirect(url_for("index"))

    owner_id = session.get("owner_id", "")
    # Selalu simpan secara privat agar riwayat tidak tampil ke publik
    is_private = 1

    report_id = save_report(
        target_url=result["target_url"],
        status_code=result["status_code"],
        score=result["score"],
        grade=result["grade"],
        findings=result["findings"],
        owner_id=owner_id,
        is_private=is_private,
    )
    return redirect(url_for("view_report", report_id=report_id))


@app.route("/report/<int:report_id>")
def view_report(report_id):
    owner_id = session.get("owner_id", "")
    report = get_report_by_id(report_id)
    if not _can_access_report(report, owner_id):
        flash("Laporan tidak ditemukan atau bersifat privat pada sesi lain.", "error")
        return redirect(url_for("index"))
    return render_template("report.html", report=report)


@app.route("/export/<int:report_id>")
def export_report(report_id):
    owner_id = session.get("owner_id", "")
    report = get_report_by_id(report_id)
    if not _can_access_report(report, owner_id):
        flash("Laporan tidak ditemukan atau Anda tidak memiliki akses.", "error")
        return redirect(url_for("index"))

    export_payload = {
        "id": report["id"],
        "target_url": report["target_url"],
        "status_code": report["status_code"],
        "score": report["score"],
        "grade": report["grade"],
        "scanned_at": report["scanned_at"],
        "findings": report["findings"],
    }
    json_bytes = json.dumps(export_payload, indent=2, ensure_ascii=False)
    return Response(
        json_bytes,
        mimetype="application/json",
        headers={
            "Content-Disposition": f"attachment; filename=verisec_report_{report_id}.json"
        },
    )


@app.route("/export/<int:report_id>/csv")
def export_report_csv(report_id):
    owner_id = session.get("owner_id", "")
    report = get_report_by_id(report_id)
    if not _can_access_report(report, owner_id):
        flash("Laporan tidak ditemukan atau Anda tidak memiliki akses.", "error")
        return redirect(url_for("index"))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["Check", "Status", "Severity", "OWASP", "Detected Value", "Description", "Remediation"]
    )
    for item in report.get("findings") or []:
        writer.writerow(
            [
                _sanitize_csv_cell(item.get("check", "")),
                _sanitize_csv_cell(item.get("status", "")),
                _sanitize_csv_cell(item.get("severity", "")),
                _sanitize_csv_cell(item.get("owasp", "")),
                _sanitize_csv_cell(item.get("value", "")),
                _sanitize_csv_cell(item.get("desc", "")),
                _sanitize_csv_cell(item.get("fix", "")),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f"attachment; filename=verisec_report_{report_id}.csv"
        },
    )


@app.route("/delete/<int:report_id>", methods=["POST"])
def remove_report(report_id):
    if not _verify_csrf():
        flash("Token keamanan tidak valid. Penghapusan dibatalkan.", "error")
        return redirect(url_for("index"))

    owner_id = session.get("owner_id", "")
    deleted = delete_report(report_id, owner_id=owner_id)
    if deleted:
        flash(f"Laporan #{report_id} berhasil dihapus.", "success")
    else:
        flash("Laporan tidak ditemukan atau tidak dapat dihapus dari sesi ini.", "error")
    return redirect(url_for("index"))


@app.route("/compare")
def compare_reports():
    init_db()
    owner_id = session.get("owner_id", "")
    reports = get_visible_reports(owner_id=owner_id, limit=50)

    def safe_int(val):
        try:
            return int(val)
        except (TypeError, ValueError):
            return None

    base_id = safe_int(request.args.get("base_id"))
    target_id = safe_int(request.args.get("target_id"))

    if len(reports) >= 2:
        if base_id is None and target_id is None:
            target_id = reports[0]["id"]
            base_id = reports[1]["id"]
        elif base_id is not None and target_id is None:
            target_id = next((r["id"] for r in reports if r["id"] != base_id), None)
        elif target_id is not None and base_id is None:
            base_id = next((r["id"] for r in reports if r["id"] != target_id), None)

    def load_allowed_report(rep_id):
        if rep_id is None:
            return None
        rep = get_report_by_id(rep_id)
        if not _can_access_report(rep, owner_id):
            return None
        return rep

    base_report = load_allowed_report(base_id)
    target_report = load_allowed_report(target_id)

    comparison_rows = []
    score_delta = 0
    improved_count = 0
    regressed_count = 0
    unchanged_count = 0

    if base_report and target_report:
        score_delta = int(target_report.get("score", 0)) - int(base_report.get("score", 0))
        status_rank = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}

        base_map = {
            f.get("check", f"Check {i}"): f
            for i, f in enumerate(base_report.get("findings") or [])
        }
        target_map = {
            f.get("check", f"Check {i}"): f
            for i, f in enumerate(target_report.get("findings") or [])
        }

        all_checks = list(dict.fromkeys(list(base_map.keys()) + list(target_map.keys())))
        for check_name in all_checks:
            b_item = base_map.get(check_name) or {}
            t_item = target_map.get(check_name) or {}
            b_status = b_item.get("status", "N/A")
            t_status = t_item.get("status", "N/A")

            b_rank = status_rank.get(b_status, -1)
            t_rank = status_rank.get(t_status, -1)

            if b_status == t_status:
                change = "SAME"
                unchanged_count += 1
            elif t_rank > b_rank:
                change = "IMPROVED"
                improved_count += 1
            elif t_rank < b_rank:
                change = "REGRESSED"
                regressed_count += 1
            else:
                change = "CHANGED"
                unchanged_count += 1

            comparison_rows.append(
                {
                    "check": check_name,
                    "before_status": b_status,
                    "after_status": t_status,
                    "before_value": b_item.get("value", "-"),
                    "after_value": t_item.get("value", "-"),
                    "change": change,
                }
            )

    return render_template(
        "compare.html",
        reports=reports,
        base_id=base_id,
        target_id=target_id,
        base_report=base_report,
        target_report=target_report,
        comparison_rows=comparison_rows,
        score_delta=score_delta,
        improved_count=improved_count,
        regressed_count=regressed_count,
        unchanged_count=unchanged_count,
    )


@app.errorhandler(404)
def not_found_handler(e):
    return (
        "<div style='font-family:sans-serif;background:#020617;color:#e2e8f0;min-height:100vh;"
        "display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;'>"
        "<h2 style='color:#22d3ee;'>404 - Halaman Tidak Ditemukan</h2>"
        "<p>Alamat yang diminta tidak tersedia di VeriSec.</p>"
        "<a href='/' style='margin-top:12px;color:#34d399;font-weight:bold;'>Kembali ke Beranda</a>"
        "</div>"
    ), 404


@app.errorhandler(500)
def server_error_handler(e):
    return (
        "<div style='font-family:sans-serif;background:#020617;color:#e2e8f0;min-height:100vh;"
        "display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;'>"
        "<h2 style='color:#fb7185;'>500 - Gangguan Internal Server</h2>"
        "<p>Terjadi kendala saat memproses permintaan. Silakan coba lagi.</p>"
        "<a href='/' style='margin-top:12px;color:#34d399;font-weight:bold;'>Kembali ke Beranda</a>"
        "</div>"
    ), 500


if __name__ == "__main__":
    app.run(debug=DEBUG_MODE)

import csv
import io
import json
import os
import secrets
from flask import (
    Flask, Response, render_template, request,
    redirect, url_for, flash, session, send_from_directory
)
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from db import (
    init_db, save_report, get_visible_reports,
    get_report_by_id, delete_report_if_owner
)
from scanner import run_security_audit
from metadata import (
    APP_VERSION,
    APP_RELEASE_DATE,
    CHANGELOG,
    METHODOLOGY_STAGES,
    INTERNATIONAL_STANDARDS,
    GRADE_RUBRIC,
)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)

from metadata import updates_bp
app.register_blueprint(updates_bp)

is_debug = os.environ.get("FLASK_DEBUG", "1") == "1"
app.secret_key = os.environ.get("SECRET_KEY", "verisec_audit_secret_key_dev")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = not is_debug
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024

if os.environ.get("TRUST_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["150 per hour", "40 per minute"],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
)

init_db()

STATUS_RANK = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def get_owner_id():
    """Identitas anonim per sesi browser untuk melindungi laporan Private & hak Hapus."""
    if "owner_id" not in session:
        session["owner_id"] = secrets.token_hex(16)
    return session["owner_id"]


def verify_csrf():
    session_token = session.get("csrf_token", "")
    form_token = request.form.get("csrf_token", "")
    return bool(session_token) and secrets.compare_digest(session_token, form_token)


def can_access_report(report):
    if not report:
        return False
    if report["is_private"] == 1:
        return report["owner_id"] == get_owner_id()
    return True


@app.context_processor
def inject_security_context():
    return {
        "csrf_token": get_csrf_token(),
        "current_owner_id": get_owner_id()
    }

@app.context_processor
def inject_app_metadata():
    return {
        "app_version": APP_VERSION,
        "app_release_date": APP_RELEASE_DATE,
        "latest_release": CHANGELOG[0] if CHANGELOG else None,
    }


@app.after_request
def apply_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    if not is_debug:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def sanitize_csv_cell(value):
    text = str(value or "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_comparison(before_report, after_report):
    before_map = {item["check"]: item for item in before_report["findings"]}
    after_map = {item["check"]: item for item in after_report["findings"]}

    ordered_checks = list(after_map.keys()) + [
        check for check in before_map.keys() if check not in after_map
    ]

    comparison_items = []
    summary = {"IMPROVED": 0, "REGRESSED": 0, "CHANGED": 0, "UNCHANGED": 0, "NEW": 0}

    for check_name in ordered_checks:
        before_item = before_map.get(check_name)
        after_item = after_map.get(check_name)

        if before_item and after_item:
            b_rank = STATUS_RANK.get(before_item["status"], 1)
            a_rank = STATUS_RANK.get(after_item["status"], 1)

            if a_rank > b_rank:
                delta = "IMPROVED"
            elif a_rank < b_rank:
                delta = "REGRESSED"
            elif before_item["value"] != after_item["value"]:
                delta = "CHANGED"
            else:
                delta = "UNCHANGED"
        elif after_item and not before_item:
            delta = "NEW"
        else:
            delta = "CHANGED"

        summary[delta] += 1
        comparison_items.append({
            "check": check_name,
            "delta": delta,
            "before": before_item,
            "after": after_item,
            "fix": (after_item or before_item).get("fix", "")
        })

    return comparison_items, summary


@app.errorhandler(404)
def not_found_handler(e):
    return (
        "<h2>404 - Halaman Tidak Ditemukan</h2>"
        "<p>Alamat yang diminta tidak tersedia di VeriSec.</p>"
        "<a href='/'>Kembali ke Beranda</a>"
    ), 404


@app.errorhandler(429)
def ratelimit_handler(e):
    flash("Batas pemindaian tercapai (maksimal 10 scan/menit). Tunggu sebentar sebelum mencoba lagi.", "error")
    reports = get_visible_reports(get_owner_id())
    return render_template("index.html", reports=reports), 429


@app.errorhandler(500)
def server_error_handler(e):
    return (
        "<h2>500 - Gangguan Internal Server</h2>"
        "<p>Terjadi kendala saat memproses permintaan. Silakan coba lagi.</p>"
        "<a href='/'>Kembali ke Beranda</a>"
    ), 500


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(
        os.path.join(app.root_path, "static"),
        "favicon.svg",
        mimetype="image/svg+xml"
    )


@app.route("/")
def index():
    reports = get_visible_reports(get_owner_id())
    return render_template("index.html", reports=reports)


@app.route("/scan", methods=["POST"])
@limiter.limit("10 per minute; 50 per hour")
def scan():
    if not verify_csrf():
        flash("Token keamanan (CSRF) tidak valid atau kedaluwarsa. Muat ulang halaman lalu coba lagi.", "error")
        return redirect(url_for("index"))

    if request.form.get("website_confirm", "").strip():
        flash("Permintaan otomatis terdeteksi dan diblokir.", "error")
        return redirect(url_for("index"))

    if request.form.get("consent_agree") != "on":
        flash("Centang pernyataan izin audit etis terlebih dahulu sebelum memulai pemindaian.", "error")
        return redirect(url_for("index"))

    target_url = request.form.get("target_url", "").strip()
    if not target_url:
        flash("Masukkan URL yang valid terlebih dahulu.", "error")
        return redirect(url_for("index"))

    is_private = request.form.get("is_private") == "on"
    result = run_security_audit(target_url)

    if not result["success"]:
        flash(result["error"], "error")
        return redirect(url_for("index"))

    report_id = save_report(
        target_url=result["target_url"],
        status_code=result["status_code"],
        score=result["score"],
        grade=result["grade"],
        findings=result["findings"],
        owner_id=get_owner_id(),
        is_private=is_private
    )
    return redirect(url_for("view_report", report_id=report_id))


@app.route("/report/<int:report_id>")
def view_report(report_id):
    report = get_report_by_id(report_id)
    if not can_access_report(report):
        flash("Laporan tidak ditemukan atau bersifat privat.", "error")
        return redirect(url_for("index"))
    return render_template("report.html", report=report)


@app.route("/report/<int:report_id>/export")
def export_report(report_id):
    report = get_report_by_id(report_id)
    if not can_access_report(report):
        flash("Laporan tidak ditemukan atau bersifat privat.", "error")
        return redirect(url_for("index"))

    export_data = {
        "id": report["id"],
        "target_url": report["target_url"],
        "status_code": report["status_code"],
        "score": report["score"],
        "grade": report["grade"],
        "scanned_at": report["scanned_at"],
        "is_private": bool(report["is_private"]),
        "findings": report["findings"]
    }
    return Response(
        json.dumps(export_data, indent=2, ensure_ascii=False),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=verisec_report_{report_id}.json"}
    )


@app.route("/report/<int:report_id>/csv")
def export_report_csv(report_id):
    report = get_report_by_id(report_id)
    if not can_access_report(report):
        flash("Laporan tidak ditemukan atau bersifat privat.", "error")
        return redirect(url_for("index"))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Report ID", "Target URL", "Score", "Grade",
        "Check", "Status", "Severity", "OWASP", "Detected Value", "Recommendation"
    ])

    for item in report["findings"]:
        writer.writerow([
            report["id"],
            sanitize_csv_cell(report["target_url"]),
            report["score"],
            report["grade"],
            sanitize_csv_cell(item.get("check", "")),
            sanitize_csv_cell(item.get("status", "")),
            sanitize_csv_cell(item.get("severity", item.get("status", ""))),
            sanitize_csv_cell(item.get("owasp", "-")),
            sanitize_csv_cell(item.get("value", "")),
            sanitize_csv_cell(item.get("fix", ""))
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=verisec_report_{report_id}.csv"}
    )


@app.route("/report/<int:report_id>/delete", methods=["POST"])
@limiter.limit("20 per minute")
def remove_report(report_id):
    if not verify_csrf():
        flash("Token keamanan tidak valid. Gagal menghapus laporan.", "error")
        return redirect(url_for("index"))

    deleted = delete_report_if_owner(report_id, get_owner_id())
    if deleted:
        flash(f"Riwayat laporan #{report_id} berhasil dihapus.", "success")
    else:
        flash("Akses ditolak: Anda hanya dapat menghapus laporan yang dibuat pada sesi browser ini.", "error")
    return redirect(url_for("index"))


@app.route("/compare")
def compare_reports():
    init_db()
    owner_id = session.get("owner_id", "")
    raw_reports = get_visible_reports(owner_id=owner_id, limit=50)
    reports = [dict(r) for r in raw_reports]

    def safe_int(val):
        try:
            return int(val)
        except (TypeError, ValueError):
            return None

    base_id = safe_int(request.args.get("base_id"))
    target_id = safe_int(request.args.get("target_id"))

    # Pilih otomatis 2 laporan terbaru jika pengguna membuka /compare tanpa parameter
    if len(reports) >= 2:
        if base_id is None and target_id is None:
            target_id = reports[0]["id"]
            base_id = reports[1]["id"]
        elif base_id is not None and target_id is None:
            other = next((r["id"] for r in reports if r["id"] != base_id), None)
            target_id = other
        elif target_id is not None and base_id is None:
            other = next((r["id"] for r in reports if r["id"] != target_id), None)
            base_id = other

    def load_allowed_report(rep_id):
        if rep_id is None:
            return None
        rep = get_report_by_id(rep_id)
        if not rep:
            return None
        if rep.get("is_private") and rep.get("owner_id") != owner_id:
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

            comparison_rows.append({
                "check": check_name,
                "before_status": b_status,
                "after_status": t_status,
                "before_value": b_item.get("value", "-"),
                "after_value": t_item.get("value", "-"),
                "change": change,
            })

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



    @app.route("/methodology")
    def updates_and_methodology():
        default_tab = "methodology" if request.path == "/methodology" else "changelog"
        active_tab = request.args.get("tab", default_tab)
        if active_tab not in ("changelog", "methodology"):
            active_tab = "changelog"
        return render_template(
            "updates.html",
            changelog=CHANGELOG,
            stages=METHODOLOGY_STAGES,
            standards=INTERNATIONAL_STANDARDS,
            rubric=GRADE_RUBRIC,
            active_tab=active_tab,
        )

    if base_id and target_id:
        if base_id == target_id:
            flash("Pilih dua ID laporan yang berbeda untuk dibandingkan.", "error")
        else:
            b_rep = get_report_by_id(base_id)
            a_rep = get_report_by_id(target_id)
            if not can_access_report(b_rep) or not can_access_report(a_rep):
                flash("Salah satu laporan tidak ditemukan atau bersifat privat.", "error")
            else:
                before_report = b_rep
                after_report = a_rep
                comparison_items, summary = build_comparison(before_report, after_report)
                score_delta = after_report["score"] - before_report["score"]

    return render_template(
        "compare.html",
        reports=reports,
        base_id=base_id,
        target_id=target_id,
        before_report=before_report,
        after_report=after_report,
        comparison_items=comparison_items,
        summary=summary,
        score_delta=score_delta
    )

    from metadata import updates_bp


    if __name__ == "__main__":
        app.run(debug=DEBUG_MODE)


if __name__ == "__main__":
    app.run(debug=is_debug, port=5000)

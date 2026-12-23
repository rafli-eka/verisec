from flask import Blueprint, render_template, request

updates_bp = Blueprint("updates", __name__)

APP_VERSION = "3.6.0"
APP_RELEASE_DATE = "18 Des 2026"

CHANGELOG = [
    {
        "version": "3.6.0",
        "date": "18 Des 2026",
        "tag": "LATEST",
        "summary": "Penambahan halaman Info Update berbasis Semantic Versioning dan dokumentasi Metodologi Scanning berstandar internasional.",
        "changes": [
            {"type": "NEW", "text": "Menu khusus Info Update & Versioning dengan standar Semantic Versioning 2.0.0 (MAJOR.MINOR.PATCH)."},
            {"type": "NEW", "text": "Dokumentasi Metodologi & Standar Internasional (OWASP WSTG v4.2, OWASP Top 10:2021, NIST SP 800-115, W3C, dan IETF RFC)."},
            {"type": "IMPROVED", "text": "Strip akuntabilitas standar audit pada halaman hasil laporan serta banner pembaruan di beranda."}
        ]
    },
    {
        "version": "3.5.0",
        "date": "17 Des 2026",
        "tag": "MAJOR",
        "summary": "Upgrade mesin audit ke 16 vektor paralel, audit DNS/Email, privasi sesi, dan rilis cloud produksi.",
        "changes": [
            {"type": "NEW", "text": "Audit keamanan DNS & Email (SPF, DMARC, CAA) menggunakan dnspython."},
            {"type": "NEW", "text": "Fitur Private Scan dan otorisasi hapus laporan berbasis session owner_id."},
            {"type": "SECURITY", "text": "Penguatan Anti-SSRF multi-hop redirect, CSRF token per sesi, honeypot anti-bot, dan rate limiting."},
            {"type": "IMPROVED", "text": "Eksekusi pemeriksaan paralel menggunakan ThreadPoolExecutor untuk mempercepat proses scanning."}
        ]
    },
    {
        "version": "2.0.0",
        "date": "01 Des 2026",
        "tag": "STABLE",
        "summary": "Redesain antarmuka Cyberpunk Command Center, fitur komparasi laporan, dan dukungan dwibahasa.",
        "changes": [
            {"type": "NEW", "text": "Fitur Compare Reports (Before vs. After) untuk memantau progres perbaikan keamanan website."},
            {"type": "NEW", "text": "Mode penjelasan Bahasa Awam vs. Teknis IT serta toggle antarmuka ID/EN."},
            {"type": "NEW", "text": "Ekspor laporan multi-format: JSON, CSV (dengan proteksi CSV Formula Injection), dan Cetak PDF."}
        ]
    },
    {
        "version": "1.0.0",
        "date": "27 Nov 2026",
        "tag": "INITIAL",
        "summary": "Rilis awal Passive Web Security Scanner berbasis Python Flask dan SQLite.",
        "changes": [
            {"type": "NEW", "text": "Pemeriksaan dasar HTTPS, sertifikat SSL/TLS, dan HTTP Security Headers."},
            {"type": "NEW", "text": "Sistem penilaian otomatis (Score 0–100 dan Grade A–F) beserta riwayat audit SQLite."}
        ]
    }
]

METHODOLOGY_STAGES = [
    {
        "step": "01",
        "title": "Validasi Target & Anti-SSRF Gate",
        "desc": "Resolusi DNS dan validasi IP dijalankan sebelum koneksi dibuka untuk memblokir alamat loopback, privat, maupun metadata cloud agar pemindaian aman dan terisolasi."
    },
    {
        "step": "02",
        "title": "Passive HTTP & TLS Inspection",
        "desc": "Mengirim permintaan HTTP/HTTPS standar (non-destruktif) untuk memeriksa pengalihan enkripsi, versi protokol TLS, masa berlaku sertifikat, serta kualitas nilai setiap Security Header."
    },
    {
        "step": "03",
        "title": "Parallel DNS & Metadata Audit",
        "desc": "Mengecek catatan DNS publik (TXT SPF, DMARC, dan CAA) serta file standar publik (/.well-known/security.txt dan robots.txt) secara paralel tanpa menyentuh sistem internal target."
    },
    {
        "step": "04",
        "title": "Standardized Scoring & OWASP Mapping",
        "desc": "Setiap temuan diklasifikasikan ke status PASS, WARN, FAIL, atau INFO, dipetakan ke kategori OWASP Top 10:2021, lalu dihitung ke skor 0–100 dan Grade A–F."
    }
]

INTERNATIONAL_STANDARDS = [
    {
        "domain": "Metodologi Audit Pasif",
        "standard": "NIST SP 800-115 & OWASP WSTG v4.2",
        "vectors": "Passive Reconnaissance (Non-Intrusive, Zero-Exploit)",
        "purpose": "Menjamin teknik pemeriksaan hanya membaca respons publik yang sah tanpa melakukan brute-force, injeksi payload, atau eksploitasi."
    },
    {
        "domain": "Enkripsi & Transport Layer",
        "standard": "OWASP WSTG-CRYP-01, A02:2021, RFC 6797",
        "vectors": "HTTPS Enforcement, SSL/TLS Certificate, HTTP->HTTPS Redirect, HSTS",
        "purpose": "Memastikan komunikasi antara browser pengguna dan server terenkripsi serta terlindungi dari serangan Man-in-the-Middle (MitM) dan downgrade."
    },
    {
        "domain": "HTTP Security Headers",
        "standard": "W3C CSP Level 3, WHATWG Fetch, OWASP A05:2021",
        "vectors": "CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS",
        "purpose": "Mencegah serangan sisi klien seperti Cross-Site Scripting (XSS), Clickjacking, MIME-sniffing, dan kebocoran data lintas-domain."
    },
    {
        "domain": "Keamanan Sesi & Cookie",
        "standard": "IETF RFC 6265, OWASP WSTG-SESS-02, A07:2021",
        "vectors": "Cookie Flags (Secure, HttpOnly, SameSite)",
        "purpose": "Melindungi token sesi pengguna dari pencurian melalui skrip berbahaya maupun pembajakan lintas situs (CSRF)."
    },
    {
        "domain": "Keamanan DNS & Anti-Spoofing Email",
        "standard": "IETF RFC 7208 (SPF), RFC 7489 (DMARC), RFC 8659 (CAA)",
        "vectors": "DNS SPF Record, DMARC Policy, CAA Certificate Policy",
        "purpose": "Mencegah pemalsuan alamat email domain (phishing/spoofing) dan membatasi otoritas penerbit sertifikat SSL yang sah."
    },
    {
        "domain": "Pengungkapan Informasi & Kebijakan",
        "standard": "IETF RFC 9116, RFC 9309, OWASP WSTG-INFO-02/03",
        "vectors": "security.txt, robots.txt, Server Banner Disclosure",
        "purpose": "Memeriksa keterbukaan informasi versi server dan ketersediaan kanal pelaporan kerentanan resmi."
    }
]

GRADE_RUBRIC = [
    {"grade": "A", "range": "85 – 100", "meaning": "Postur keamanan sangat baik; kontrol proteksi utama sudah terpasang dengan benar."},
    {"grade": "B", "range": "70 – 84", "meaning": "Kondisi baik; mayoritas lapisan pengaman aktif namun beberapa header/DNS dapat diperketat."},
    {"grade": "C", "range": "55 – 69", "meaning": "Cukup, tetapi memiliki beberapa konfigurasi penting yang belum aktif atau terlalu longgar."},
    {"grade": "D", "range": "40 – 54", "meaning": "Lemah; banyak pengaman standar belum diterapkan sehingga risiko celah konfigurasi meningkat."},
    {"grade": "F", "range": "0 – 39", "meaning": "Kritis; proteksi dasar (seperti HTTPS/HSTS/CSP) belum memadai dan memerlukan perbaikan prioritas."}
]


@updates_bp.app_context_processor
def inject_app_metadata():
    return {
        "app_version": APP_VERSION,
        "app_release_date": APP_RELEASE_DATE,
        "latest_release": CHANGELOG[0] if CHANGELOG else None,
    }


@updates_bp.route("/updates")
def updates_and_methodology():
    active_tab = request.args.get("tab", "changelog")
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


@updates_bp.route("/methodology")
def methodology_page():
    return render_template(
        "updates.html",
        changelog=CHANGELOG,
        stages=METHODOLOGY_STAGES,
        standards=INTERNATIONAL_STANDARDS,
        rubric=GRADE_RUBRIC,
        active_tab="methodology",
    )

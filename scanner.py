import ipaddress
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import requests

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

SENSITIVE_ROBOTS_KEYWORDS = (
    "/admin", "/wp-admin", "/login", "/backup", "/config",
    "/.env", "/phpmyadmin", "/cpanel", "/database", "/private"
)

MULTI_PART_TLDS = {
    "co.id", "my.id", "ac.id", "go.id", "or.id", "web.id", "sch.id",
    "co.uk", "org.uk", "com.au", "com.sg", "com.my"
}


def normalize_url(url):
    url = url.strip()
    if len(url) > 500:
        raise ValueError("URL terlalu panjang (maksimal 500 karakter).")
    if any(ord(ch) < 32 for ch in url):
        raise ValueError("URL mengandung karakter tidak valid.")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def extract_root_domain(hostname):
    """Mengambil domain utama untuk pengecekan DNS email (SPF/DMARC/CAA)."""
    host = (hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_forbidden_ip(ip_obj):
    if getattr(ip_obj, "ipv4_mapped", None):
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_safe_url(url):
    """Validasi Anti-SSRF: cek skema, port standar, dan blokir IP lokal/privat/metadata."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "Format URL tidak valid. Gunakan domain valid dengan http:// atau https://."

    if parsed.port and parsed.port not in (80, 443, 8080, 8443):
        return False, "Port tidak diizinkan (hanya port web standar 80, 443, 8080, 8443)."

    try:
        addr_info = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return False, "Domain tidak dapat ditemukan (DNS resolution failed)."

    for info in addr_info:
        ip_str = info[4][0].split("%")[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_forbidden_ip(ip_obj):
            return False, "Akses ditolak: Pemindaian ke alamat IP lokal, privat, atau jaringan internal tidak diizinkan."

    return True, None


def safe_get(url, headers, timeout=8, max_redirects=5, max_body_bytes=0):
    """HTTP GET aman anti-SSRF pada tiap hop redirect + batas ukuran respons."""
    current_url = url
    for _ in range(max_redirects + 1):
        is_safe, err = validate_safe_url(current_url)
        if not is_safe:
            raise ValueError(err)

        response = requests.get(
            current_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True
        )

        if response.is_redirect and "Location" in response.headers:
            next_url = urljoin(current_url, response.headers["Location"])
            response.close()
            current_url = next_url
            continue

        body_preview = ""
        if max_body_bytes > 0:
            chunks = []
            total = 0
            for chunk in response.iter_content(chunk_size=4096):
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_body_bytes:
                    break
            body_preview = b"".join(chunks)[:max_body_bytes].decode("utf-8", errors="ignore")

        response.close()
        return response, body_preview

    raise ValueError("Terlalu banyak redirect pada URL target.")


def inspect_ssl_certificate(hostname, port=443):
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
            tls_version = ssock.version()
            not_after = cert.get("notAfter")
            expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry_dt - datetime.now(timezone.utc)).days
            issuer = dict(x[0] for x in cert.get("issuer", []))
            issuer_name = issuer.get("organizationName") or issuer.get("commonName") or "Unknown"
            return {
                "tls_version": tls_version,
                "days_left": days_left,
                "expiry_date": expiry_dt.strftime("%Y-%m-%d"),
                "issuer": issuer_name
            }


def check_http_to_https_redirect(hostname, headers):
    http_url = f"http://{hostname}/"
    try:
        is_safe, _ = validate_safe_url(http_url)
        if not is_safe:
            return False, "Tidak dapat diuji"
        resp = requests.get(http_url, headers=headers, timeout=4, allow_redirects=False, stream=True)
        location = resp.headers.get("Location", "")
        status = resp.status_code
        resp.close()
        if status in (301, 302, 307, 308) and location.lower().startswith("https://"):
            return True, f"Redirect {status} -> {location[:70]}"
        return False, f"Tidak otomatis dialihkan ke HTTPS (HTTP {status})"
    except requests.exceptions.RequestException:
        return True, "Port HTTP (80) ditutup atau hanya menerima HTTPS"


def check_auxiliary_file(base_origin, path, headers):
    url = urljoin(base_origin, path)
    try:
        resp, text = safe_get(url, headers=headers, timeout=4, max_redirects=3, max_body_bytes=32768)
        return resp.status_code, text
    except Exception:
        return None, ""


def audit_dns_email_security(hostname):
    """Audit pasif DNS: SPF, DMARC, dan CAA."""
    if not HAS_DNSPYTHON:
        return {"available": False}

    root_domain = extract_root_domain(hostname)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.0

    def query_records(name, rtype):
        try:
            answers = resolver.resolve(name, rtype)
            return [r.to_text().strip('"').replace('" "', "") for r in answers]
        except Exception:
            return []

    txt_records = query_records(root_domain, "TXT")
    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]

    dmarc_records = [
        r for r in query_records(f"_dmarc.{root_domain}", "TXT")
        if r.lower().startswith("v=dmarc1")
    ]

    caa_records = query_records(root_domain, "CAA")

    return {
        "available": True,
        "domain": root_domain,
        "spf": spf_records[0] if spf_records else None,
        "dmarc": dmarc_records[0] if dmarc_records else None,
        "caa": caa_records
    }


# --- Evaluator Kualitas Isi Security Headers ---
def evaluate_csp(val):
    if not val:
        return 0, "WARN", "HIGH", "Tidak Ditemukan (Missing)", (
            "Tambahkan header: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none';"
        )
    low = val.lower()
    weak_reasons = []
    if "'unsafe-eval'" in low:
        weak_reasons.append("'unsafe-eval'")
    if "'unsafe-inline'" in low and "nonce-" not in low and "sha256-" not in low:
        weak_reasons.append("'unsafe-inline' tanpa nonce/hash")
    if re.search(r"(default-src|script-src)\s+[^;]*\*", low):
        weak_reasons.append("wildcard (*)")

    preview = val[:90] + ("..." if len(val) > 90 else "")
    if weak_reasons:
        return 8, "WARN", "MEDIUM", f"{preview} [Direktif longgar: {', '.join(weak_reasons)}]", (
            "Perketat CSP dengan menghapus 'unsafe-inline'/'unsafe-eval' atau gunakan nonce/hash pada skrip resmi."
        )
    return 15, "PASS", "PASS", preview, "Konfigurasi CSP sudah ketat."


def evaluate_hsts(val):
    if not val:
        return 0, "WARN", "HIGH", "Tidak Ditemukan (Missing)", (
            "Tambahkan header: Strict-Transport-Security: max-age=31536000; includeSubDomains"
        )
    match = re.search(r"max-age\s*=\s*(\d+)", val, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    preview = val[:90] + ("..." if len(val) > 90 else "")

    if max_age <= 0:
        return 0, "FAIL", "HIGH", f"{preview} [max-age=0 menonaktifkan HSTS]", (
            "Ubah max-age minimal menjadi 15768000 (6 bulan) atau 31536000 (1 tahun)."
        )
    if max_age < 15768000:
        return 7, "WARN", "MEDIUM", f"{preview} [max-age terlalu singkat: {max_age} detik]", (
            "Naikkan max-age HSTS ke minimal 31536000 detik (1 tahun) beserta includeSubDomains."
        )
    return 15, "PASS", "PASS", preview, "Konfigurasi HSTS sudah kuat."


def evaluate_xfo(val):
    if not val:
        return 0, "WARN", "MEDIUM", "Tidak Ditemukan (Missing)", "Tambahkan header: X-Frame-Options: DENY"
    upper = val.strip().upper()
    if upper in ("DENY", "SAMEORIGIN"):
        return 10, "PASS", "PASS", val, "Proteksi Anti-Clickjacking sudah aktif."
    return 5, "WARN", "LOW", f"{val} [Nilai tidak standar]", "Gunakan nilai X-Frame-Options: DENY atau SAMEORIGIN."


def evaluate_xcto(val):
    if not val:
        return 0, "WARN", "MEDIUM", "Tidak Ditemukan (Missing)", "Tambahkan header: X-Content-Type-Options: nosniff"
    if val.strip().lower() == "nosniff":
        return 10, "PASS", "PASS", val, "Proteksi anti MIME-sniffing sudah aktif."
    return 0, "WARN", "MEDIUM", f"{val} [Harus bernilai 'nosniff']", "Setel nilai tepat menjadi: X-Content-Type-Options: nosniff"


def evaluate_referrer(val):
    if not val:
        return 0, "WARN", "LOW", "Tidak Ditemukan (Missing)", "Tambahkan header: Referrer-Policy: strict-origin-when-cross-origin"
    low = val.lower()
    if "unsafe-url" in low:
        return 2, "WARN", "MEDIUM", f"{val} [unsafe-url membocorkan URL penuh]", (
            "Ganti menjadi: Referrer-Policy: strict-origin-when-cross-origin"
        )
    return 5, "PASS", "PASS", val[:90], "Kebijakan privasi referrer sudah baik."


def calculate_grade(score):
    score = max(0, min(100, int(score)))
    if score >= 85:
        return "A"
    elif score >= 70:
        return "B"
    elif score >= 55:
        return "C"
    elif score >= 40:
        return "D"
    return "F"


def run_security_audit(raw_url):
    findings = []
    score = 0

    try:
        target_url = normalize_url(raw_url)
        headers_req = {"User-Agent": "VeriSecAuditor/3.5 (Educational Passive Scanner)"}
        response, _ = safe_get(target_url, headers=headers_req, timeout=8, max_redirects=5, max_body_bytes=0)
        resp_headers = response.headers
        status_code = response.status_code
        final_parsed = urlparse(response.url)
        hostname = final_parsed.hostname
        base_origin = f"{final_parsed.scheme}://{final_parsed.netloc}"

        # Jalankan pemeriksaan jaringan independen secara paralel agar cepat & tidak memblokir server
        with ThreadPoolExecutor(max_workers=5) as pool:
            ssl_future = (
                pool.submit(inspect_ssl_certificate, hostname, final_parsed.port or 443)
                if response.url.startswith("https://") else None
            )
            redirect_future = pool.submit(check_http_to_https_redirect, hostname, headers_req)
            sec_txt_future = pool.submit(check_auxiliary_file, base_origin, "/.well-known/security.txt", headers_req)
            robots_future = pool.submit(check_auxiliary_file, base_origin, "/robots.txt", headers_req)
            dns_future = pool.submit(audit_dns_email_security, hostname)

            ssl_info = None
            if ssl_future:
                try:
                    ssl_info = ssl_future.result(timeout=6)
                except Exception:
                    ssl_info = None

            redirect_ok, redirect_detail = redirect_future.result(timeout=6)
            sec_status, sec_text = sec_txt_future.result(timeout=6)
            rob_status, rob_text = robots_future.result(timeout=6)
            dns_data = dns_future.result(timeout=6)

        # 1. Enkripsi HTTPS & Detail Sertifikat TLS (15 poin)
        if response.url.startswith("https://"):
            if ssl_info:
                weak_tls = ssl_info["tls_version"] in ("TLSv1", "TLSv1.1")
                expiring = ssl_info["days_left"] <= 14
                if weak_tls or expiring:
                    score += 10
                    status, sev = "WARN", "MEDIUM"
                    fix_msg = "Perbarui sertifikat segera dan nonaktifkan TLS versi lama (gunakan TLS 1.2/1.3)."
                else:
                    score += 15
                    status, sev = "PASS", "PASS"
                    fix_msg = "Pertahankan validitas sertifikat dan gunakan TLS 1.2/1.3."
                val_str = f"{ssl_info['tls_version']} | Issuer: {ssl_info['issuer']} | Exp: {ssl_info['expiry_date']} ({ssl_info['days_left']} hari)"
            else:
                score += 15
                status, sev = "PASS", "PASS"
                val_str = "Aktif (HTTPS)"
                fix_msg = "Pertahankan validitas sertifikat TLS/SSL."

            findings.append({
                "check": "Enkripsi HTTPS / SSL",
                "status": status,
                "severity": sev,
                "owasp": "A02:2021 Cryptographic Failures",
                "value": val_str,
                "desc": "Memastikan komunikasi dienkripsi dengan HTTPS dan sertifikat TLS valid serta modern.",
                "simple_desc": "Koneksi antara pengunjung dan website sudah terkunci dengan gembok HTTPS sehingga data tidak mudah disadap.",
                "fix": fix_msg
            })
        else:
            findings.append({
                "check": "Enkripsi HTTPS / SSL",
                "status": "FAIL",
                "severity": "CRITICAL",
                "owasp": "A02:2021 Cryptographic Failures",
                "value": "Tidak Aktif (HTTP Plaintext)",
                "desc": "Data dikirim tanpa enkripsi dan rentan terhadap penyadapan (Man-in-the-Middle).",
                "simple_desc": "Website belum memakai gembok HTTPS. Password atau data yang diketik pengunjung rawan diintip di Wi-Fi publik.",
                "fix": "Pasang sertifikat SSL/TLS gratis (Let's Encrypt) dan aktifkan HTTPS."
            })

        # 2. Redirect Otomatis HTTP -> HTTPS (5 poin)
        if redirect_ok and response.url.startswith("https://"):
            score += 5
            findings.append({
                "check": "Redirect Otomatis HTTP -> HTTPS",
                "status": "PASS",
                "severity": "PASS",
                "owasp": "A02:2021 Cryptographic Failures",
                "value": redirect_detail,
                "desc": "Permintaan HTTP plaintext otomatis dialihkan ke HTTPS.",
                "simple_desc": "Pengunjung yang lupa mengetik 'https://' otomatis dipindahkan ke halaman aman.",
                "fix": "Konfigurasi redirect sudah tepat."
            })
        else:
            findings.append({
                "check": "Redirect Otomatis HTTP -> HTTPS",
                "status": "WARN",
                "severity": "MEDIUM",
                "owasp": "A02:2021 Cryptographic Failures",
                "value": redirect_detail,
                "desc": "Akses http:// tidak otomatis dialihkan ke https://.",
                "simple_desc": "Pengunjung masih bisa membuka versi tidak aman jika tidak mengetik https:// sendiri.",
                "fix": "Tambahkan redirect 301 dari HTTP port 80 menuju HTTPS port 443 di server web."
            })

        # 3. Header: Content-Security-Policy (15 poin - cek kualitas)
        pts, st, sev, val, fix = evaluate_csp(resp_headers.get("Content-Security-Policy"))
        score += pts
        findings.append({
            "check": "Header: Content-Security-Policy",
            "status": st,
            "severity": sev,
            "owasp": "A03:2021 Injection / XSS",
            "value": val,
            "desc": "Membatasi sumber skrip dan aset untuk mencegah serangan Cross-Site Scripting (XSS).",
            "simple_desc": "Seperti satpam yang memblokir skrip penyusup agar peretas tidak bisa menyelipkan kode jahat ke halaman.",
            "fix": fix
        })

        # 4. Header: Strict-Transport-Security (15 poin - cek kualitas max-age)
        pts, st, sev, val, fix = evaluate_hsts(resp_headers.get("Strict-Transport-Security"))
        score += pts
        findings.append({
            "check": "Header: Strict-Transport-Security",
            "status": st,
            "severity": sev,
            "owasp": "A02:2021 Cryptographic Failures",
            "value": val,
            "desc": "Memaksa browser hanya memakai HTTPS dalam durasi panjang untuk mencegah SSL Stripping.",
            "simple_desc": "Mengunci browser agar selalu memakai jalur aman HTTPS dan menolak diturunkan ke jalur biasa.",
            "fix": fix
        })

        # 5. Header: X-Frame-Options (10 poin)
        pts, st, sev, val, fix = evaluate_xfo(resp_headers.get("X-Frame-Options"))
        score += pts
        findings.append({
            "check": "Header: X-Frame-Options",
            "status": st,
            "severity": sev,
            "owasp": "A05:2021 Security Misconfiguration",
            "value": val,
            "desc": "Melindungi situs dari serangan Clickjacking dengan melarang halaman dimuat di dalam <iframe>.",
            "simple_desc": "Mencegah situs penipu menumpuk halaman website ini untuk memancing pengunjung salah klik.",
            "fix": fix
        })

        # 6. Header: X-Content-Type-Options (10 poin)
        pts, st, sev, val, fix = evaluate_xcto(resp_headers.get("X-Content-Type-Options"))
        score += pts
        findings.append({
            "check": "Header: X-Content-Type-Options",
            "status": st,
            "severity": sev,
            "owasp": "A05:2021 Security Misconfiguration",
            "value": val,
            "desc": "Mencegah MIME-sniffing yang dapat memicu eksekusi file tidak aman sebagai skrip.",
            "simple_desc": "Memaksa browser mematuhi jenis file asli supaya file biasa tidak bisa menyamar jadi skrip berbahaya.",
            "fix": fix
        })

        # 7. Header: Referrer-Policy (5 poin)
        pts, st, sev, val, fix = evaluate_referrer(resp_headers.get("Referrer-Policy"))
        score += pts
        findings.append({
            "check": "Header: Referrer-Policy",
            "status": st,
            "severity": sev,
            "owasp": "A01:2021 Broken Access Control",
            "value": val,
            "desc": "Mengontrol informasi alamat asal yang dikirim saat pengguna berpindah ke situs lain.",
            "simple_desc": "Menjaga privasi agar alamat halaman sensitif pengunjung tidak ikut terbocor ke situs luar.",
            "fix": fix
        })

        # 8. Header: Permissions-Policy (5 poin)
        pp_val = resp_headers.get("Permissions-Policy")
        if pp_val:
            score += 5
            findings.append({
                "check": "Header: Permissions-Policy",
                "status": "PASS",
                "severity": "PASS",
                "owasp": "A05:2021 Security Misconfiguration",
                "value": pp_val[:90] + ("..." if len(pp_val) > 90 else ""),
                "desc": "Membatasi akses fitur browser sensitif seperti kamera, mikrofon, dan lokasi.",
                "simple_desc": "Mengunci izin kamera, mikrofon, dan GPS agar tidak disalahgunakan skrip pihak ketiga.",
                "fix": "Konfigurasi sudah terpasang."
            })
        else:
            findings.append({
                "check": "Header: Permissions-Policy",
                "status": "WARN",
                "severity": "LOW",
                "owasp": "A05:2021 Security Misconfiguration",
                "value": "Tidak Ditemukan (Missing)",
                "desc": "Membatasi akses fitur browser sensitif seperti kamera, mikrofon, dan geolokasi.",
                "simple_desc": "Belum ada pembatasan izin fitur perangkat (kamera/mikrofon/lokasi) di tingkat browser.",
                "fix": "Tambahkan header: Permissions-Policy: geolocation=(), microphone=(), camera=()"
            })

        # 9. Audit Keamanan Cookie (5 poin)
        weak_cookies = []
        for cookie in response.cookies:
            rest_dict = getattr(cookie, "_rest", {}) or {}
            rest_lower = {k.lower(): v for k, v in rest_dict.items()}
            missing_flags = []
            if not cookie.secure:
                missing_flags.append("Secure")
            if "httponly" not in rest_lower:
                missing_flags.append("HttpOnly")
            if "samesite" not in rest_lower:
                missing_flags.append("SameSite")
            if missing_flags:
                weak_cookies.append(f"{cookie.name} (kurang: {', '.join(missing_flags)})")

        if not weak_cookies:
            score += 5
            findings.append({
                "check": "Keamanan Cookie (Set-Cookie)",
                "status": "PASS",
                "severity": "PASS",
                "owasp": "A07:2021 Identification & Auth Failures",
                "value": "Aman / Tidak ada cookie rentan terdeteksi",
                "desc": "Atribut Secure, HttpOnly, dan SameSite melindungi sesi pengguna dari pembajakan.",
                "simple_desc": "Tiket sesi login pengunjung sudah dikunci sehingga sulit dicuri lewat skrip jahat.",
                "fix": "Konfigurasi cookie sudah baik."
            })
        else:
            findings.append({
                "check": "Keamanan Cookie (Set-Cookie)",
                "status": "WARN",
                "severity": "MEDIUM",
                "owasp": "A07:2021 Identification & Auth Failures",
                "value": "; ".join(weak_cookies)[:100],
                "desc": "Cookie tanpa flag lengkap rentan dicuri lewat XSS atau dikirim lewat jaringan tidak aman.",
                "simple_desc": "Ada file sesi (cookie) yang belum dikunci penuh sehingga lebih rawan dibajak.",
                "fix": "Aktifkan flag Secure, HttpOnly, dan SameSite=Lax/Strict pada setiap cookie sesi."
            })

        # 10 & 11 & 12. Audit DNS & Email Security (SPF: 5 poin, DMARC: 5 poin, CAA: Info)
        if dns_data.get("available"):
            dom = dns_data["domain"]

            # SPF
            spf = dns_data["spf"]
            if spf:
                if "+all" in spf.lower() or "?all" in spf.lower():
                    score += 2
                    findings.append({
                        "check": "DNS Email: SPF Record",
                        "status": "WARN",
                        "severity": "MEDIUM",
                        "owasp": "A05:2021 Security Misconfiguration",
                        "value": f"{dom}: {spf[:85]} [Terlalu permisif]",
                        "desc": "SPF dengan +all/?all tidak efektif memblokir pemalsuan pengirim email.",
                        "simple_desc": "Perlindungan anti-email palsu (SPF) sudah ada, tetapi aturannya masih terlalu longgar.",
                        "fix": "Ubah akhiran SPF menjadi ~all (softfail) atau -all (hardfail) pada TXT record DNS."
                    })
                else:
                    score += 5
                    findings.append({
                        "check": "DNS Email: SPF Record",
                        "status": "PASS",
                        "severity": "PASS",
                        "owasp": "A05:2021 Security Misconfiguration",
                        "value": f"{dom}: {spf[:90]}",
                        "desc": "SPF menentukan server email resmi yang diizinkan mengirim email atas nama domain.",
                        "simple_desc": "Domain sudah punya daftar pengirim email resmi sehingga lebih sulit dipalsukan untuk phishing.",
                        "fix": "Pertahankan daftar server pengirim pada TXT SPF record."
                    })
            else:
                findings.append({
                    "check": "DNS Email: SPF Record",
                    "status": "WARN",
                    "severity": "MEDIUM",
                    "owasp": "A05:2021 Security Misconfiguration",
                    "value": f"Tidak ditemukan SPF TXT record pada {dom}",
                    "desc": "Tanpa SPF, penyerang lebih mudah mengirim email spoofing mengatasnamakan domain Anda.",
                    "simple_desc": "Domain belum memiliki perlindungan anti-email palsu (SPF), rawan dipakai penipu untuk phishing.",
                    "fix": f"Tambahkan TXT record di DNS {dom}: v=spf1 -all (jika tidak mengirim email) atau cantumkan server mail resmi Anda."
                })

            # DMARC
            dmarc = dns_data["dmarc"]
            if dmarc:
                low_dmarc = dmarc.lower()
                if "p=reject" in low_dmarc or "p=quarantine" in low_dmarc:
                    score += 5
                    findings.append({
                        "check": "DNS Email: DMARC Policy",
                        "status": "PASS",
                        "severity": "PASS",
                        "owasp": "A05:2021 Security Misconfiguration",
                        "value": f"_dmarc.{dom}: {dmarc[:90]}",
                        "desc": "DMARC aktif menegakkan penolakan/karantina terhadap email palsu yang mengatasnamakan domain.",
                        "simple_desc": "Email palsu yang mengatasnamakan domain ini akan otomatis ditolak atau masuk karantina spam.",
                        "fix": "Konfigurasi DMARC sudah melindungi reputasi domain."
                    })
                else:
                    score += 3
                    findings.append({
                        "check": "DNS Email: DMARC Policy",
                        "status": "WARN",
                        "severity": "LOW",
                        "owasp": "A05:2021 Security Misconfiguration",
                        "value": f"_dmarc.{dom}: {dmarc[:85]} [Mode monitoring p=none]",
                        "desc": "DMARC dengan p=none hanya memantau tanpa memblokir email phishing.",
                        "simple_desc": "Perlindungan DMARC baru dalam mode pantau; belum aktif memblokir email penipuan.",
                        "fix": "Tingkatkan kebijakan DMARC secara bertahap dari p=none ke p=quarantine lalu p=reject."
                    })
            else:
                findings.append({
                    "check": "DNS Email: DMARC Policy",
                    "status": "WARN",
                    "severity": "MEDIUM",
                    "owasp": "A05:2021 Security Misconfiguration",
                    "value": f"Tidak ditemukan record _dmarc.{dom}",
                    "desc": "Tanpa DMARC, penerima email tidak mendapat instruksi tegas saat mendeteksi spoofing domain.",
                    "simple_desc": "Belum ada aturan DMARC untuk memblokir email palsu yang mencatut nama domain Anda.",
                    "fix": f"Tambahkan TXT record _dmarc.{dom}: v=DMARC1; p=quarantine; rua=mailto:dmarc@{dom}"
                })

            # CAA
            caa = dns_data["caa"]
            if caa:
                findings.append({
                    "check": "DNS SSL: CAA Record",
                    "status": "PASS",
                    "severity": "PASS",
                    "owasp": "A02:2021 Cryptographic Failures",
                    "value": "; ".join(caa)[:95],
                    "desc": "CAA membatasi Certificate Authority (CA) mana saja yang boleh menerbitkan sertifikat SSL untuk domain.",
                    "simple_desc": "Domain membatasi penerbit sertifikat SSL resmi agar pihak asing tidak sembarangan membuat sertifikat palsu.",
                    "fix": "Konfigurasi CAA sudah terpasang."
                })
            else:
                findings.append({
                    "check": "DNS SSL: CAA Record",
                    "status": "INFO",
                    "severity": "INFO",
                    "owasp": "A02:2021 Cryptographic Failures",
                    "value": f"Tidak ditemukan CAA record pada {dom}",
                    "desc": "CAA bersifat opsional namun disarankan untuk mengontrol penerbitan sertifikat SSL domain.",
                    "simple_desc": "Belum ada pembatasan penerbit SSL di DNS (opsional, disarankan untuk keamanan ekstra).",
                    "fix": f"Tambahkan CAA record di DNS, contoh: 0 issue \"letsencrypt.org\""
                })
        else:
            findings.append({
                "check": "DNS Email & SSL (SPF / DMARC / CAA)",
                "status": "INFO",
                "severity": "INFO",
                "owasp": "A05:2021 Security Misconfiguration",
                "value": "Modul dnspython belum terinstal di server scanner",
                "desc": "Pustaka dnspython dibutuhkan untuk memeriksa record SPF, DMARC, dan CAA secara pasif.",
                "simple_desc": "Fitur cek keamanan email/DNS belum aktif karena modul dnspython belum dipasang.",
                "fix": "Jalankan di terminal: pip install dnspython"
            })

        # 13. Standar Security.txt (5 poin)
        if sec_status == 200 and "contact:" in sec_text.lower():
            score += 5
            findings.append({
                "check": "Standar Security.txt (RFC 9116)",
                "status": "PASS",
                "severity": "PASS",
                "owasp": "Best Practice / Disclosure",
                "value": "Tersedia di /.well-known/security.txt",
                "desc": "Menyediakan kontak resmi bagi peneliti keamanan untuk melaporkan celah secara bertanggung jawab.",
                "simple_desc": "Website punya kontak resmi sehingga penemu bug tahu harus melapor ke mana.",
                "fix": "Pastikan kontak dan tanggal Expires di security.txt selalu terbaru."
            })
        else:
            findings.append({
                "check": "Standar Security.txt (RFC 9116)",
                "status": "INFO",
                "severity": "INFO",
                "owasp": "Best Practice / Disclosure",
                "value": "Tidak ditemukan di /.well-known/security.txt",
                "desc": "File standar RFC 9116 memudahkan pelaporan kerentanan secara etis.",
                "simple_desc": "Belum ada file kontak keamanan resmi (tidak berbahaya, tetapi disarankan untuk web profesional).",
                "fix": "Buat file /.well-known/security.txt berisi: Contact: mailto:security@domainanda.com"
            })

        # 14. Kebijakan CORS
        acao = resp_headers.get("Access-Control-Allow-Origin")
        if acao == "*":
            findings.append({
                "check": "Kebijakan CORS",
                "status": "WARN",
                "severity": "MEDIUM",
                "owasp": "A01:2021 Broken Access Control",
                "value": "Access-Control-Allow-Origin: *",
                "desc": "Wildcard (*) mengizinkan domain mana pun membaca respons melalui browser.",
                "simple_desc": "Website mengizinkan situs asing membaca datanya; berisiko jika halaman berisi data pribadi.",
                "fix": "Batasi Access-Control-Allow-Origin hanya ke domain tepercaya."
            })
        else:
            findings.append({
                "check": "Kebijakan CORS",
                "status": "PASS",
                "severity": "PASS",
                "owasp": "A01:2021 Broken Access Control",
                "value": acao if acao else "Tidak diekspos (Default ketat)",
                "desc": "Kebijakan lintas-origin tidak menggunakan wildcard terbuka.",
                "simple_desc": "Website tidak sembarangan mengizinkan situs lain membaca datanya.",
                "fix": "Tidak perlu tindakan."
            })

        # 15. Audit File robots.txt
        if rob_status == 200 and rob_text.strip():
            lower_rob = rob_text.lower()
            exposed = [kw for kw in SENSITIVE_ROBOTS_KEYWORDS if kw in lower_rob]
            if exposed:
                findings.append({
                    "check": "Audit File robots.txt",
                    "status": "WARN",
                    "severity": "LOW",
                    "owasp": "A01:2021 Broken Access Control",
                    "value": f"Terdeteksi petunjuk path sensitif: {', '.join(exposed[:5])}",
                    "desc": "Mencantumkan folder admin/backup di robots.txt memudahkan pemetaan target oleh penyerang.",
                    "simple_desc": "File robots.txt tanpa sengaja menyebutkan nama halaman sensitif seperti admin/login.",
                    "fix": "Lindungi halaman sensitif dengan autentikasi server, bukan sekadar Disallow di robots.txt."
                })
            else:
                findings.append({
                    "check": "Audit File robots.txt",
                    "status": "PASS",
                    "severity": "PASS",
                    "owasp": "A01:2021 Broken Access Control",
                    "value": "Tersedia & tidak mengekspos path sensitif umum",
                    "desc": "File robots.txt tersedia tanpa menyebutkan direktori sensitif umum.",
                    "simple_desc": "File robots.txt aman dan tidak membocorkan folder rahasia.",
                    "fix": "Tidak perlu tindakan."
                })
        else:
            findings.append({
                "check": "Audit File robots.txt",
                "status": "INFO",
                "severity": "INFO",
                "owasp": "A01:2021 Broken Access Control",
                "value": "Tidak ditemukan / tidak dapat dibaca",
                "desc": "Tidak ditemukan file robots.txt publik pada root domain.",
                "simple_desc": "Website tidak memiliki file robots.txt (bersifat opsional).",
                "fix": "Opsional: tambahkan robots.txt tanpa menyebutkan path rahasia."
            })

        # 16. Server Banner / Information Disclosure
        server_banner = resp_headers.get("Server") or resp_headers.get("X-Powered-By")
        if server_banner:
            findings.append({
                "check": "Server Banner / Info Disclosure",
                "status": "INFO",
                "severity": "LOW",
                "owasp": "A05:2021 Security Misconfiguration",
                "value": server_banner,
                "desc": "Header mengekspos jenis atau versi web server/framework yang digunakan.",
                "simple_desc": "Server menyebut jenis mesin yang dipakai; sebaiknya disembunyikan agar celah spesifik lebih sulit ditebak.",
                "fix": "Sembunyikan versi server (Nginx: server_tokens off; Apache: ServerTokens Prod)."
            })
        else:
            findings.append({
                "check": "Server Banner / Info Disclosure",
                "status": "PASS",
                "severity": "PASS",
                "owasp": "A05:2021 Security Misconfiguration",
                "value": "Tersembunyi",
                "desc": "Server tidak mengekspos informasi versi perangkat lunak secara terbuka.",
                "simple_desc": "Identitas mesin server disembunyikan dengan rapi.",
                "fix": "Tidak perlu tindakan."
            })

        score = max(0, min(100, score))
        grade = calculate_grade(score)
        return {
            "success": True,
            "target_url": response.url,
            "status_code": status_code,
            "score": score,
            "grade": grade,
            "findings": findings
        }

    except ValueError as ve:
        return {"success": False, "error": str(ve)}
    except requests.exceptions.SSLError:
        return {
            "success": False,
            "error": "Sertifikat SSL tidak valid atau kedaluwarsa (SSL Verification Failed)."
        }
    except requests.exceptions.RequestException:
        return {
            "success": False,
            "error": "Gagal menghubungi server target: Pastikan URL aktif dan dapat diakses publik."
        }

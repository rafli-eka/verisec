(function () {
    // 1. Inisialisasi Ikon Lucide
    if (window.lucide) {
        lucide.createIcons();
    }

    // 2. Efek Kursor Jaringan Partikel Cyberpunk (terinspirasi video referensi)
    const canvas = document.getElementById("cyberCanvas");
    const cursorGlow = document.getElementById("cursorGlow");
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const isCoarsePointer = window.matchMedia("(pointer: coarse)").matches;

    if (canvas && !prefersReducedMotion) {
        const ctx = canvas.getContext("2d");
        let width = (canvas.width = window.innerWidth);
        let height = (canvas.height = window.innerHeight);

        const colors = ["#00f3ff", "#00ff9d", "#ff00ea"];
        const mouse = { x: -9999, y: -9999, active: false };
        const baseCount = isCoarsePointer ? 24 : Math.min(68, Math.floor((width * height) / 22000));
        const particles = [];
        const trailNodes = [];

        class Particle {
            constructor(x, y, isTrail = false) {
                this.x = x !== undefined ? x : Math.random() * width;
                this.y = y !== undefined ? y : Math.random() * height;
                this.vx = (Math.random() - 0.5) * (isTrail ? 1.1 : 0.45);
                this.vy = (Math.random() - 0.5) * (isTrail ? 1.1 : 0.45);
                this.radius = isTrail ? Math.random() * 2 + 1.5 : Math.random() * 1.8 + 1.1;
                this.color = colors[Math.floor(Math.random() * colors.length)];
                this.isTrail = isTrail;
                this.life = isTrail ? 1.0 : 999;
            }
            update() {
                this.x += this.vx;
                this.y += this.vy;

                if (this.isTrail) {
                    this.life -= 0.022;
                    return;
                }

                if (this.x < 0 || this.x > width) this.vx *= -1;
                if (this.y < 0 || this.y > height) this.vy *= -1;

                // Tarikan magnetik halus ke arah kursor
                if (mouse.active) {
                    const dx = mouse.x - this.x;
                    const dy = mouse.y - this.y;
                    const dist = Math.hypot(dx, dy);
                    if (dist < 170 && dist > 20) {
                        this.x += (dx / dist) * 0.45;
                        this.y += (dy / dist) * 0.45;
                    }
                }
            }
            draw() {
                ctx.beginPath();
                ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
                ctx.fillStyle = this.color;
                ctx.globalAlpha = this.isTrail ? Math.max(0, this.life * 0.85) : 0.65;
                ctx.fill();
                ctx.globalAlpha = 1;
            }
        }

        for (let i = 0; i < baseCount; i++) {
            particles.push(new Particle());
        }

        window.addEventListener("resize", () => {
            width = canvas.width = window.innerWidth;
            height = canvas.height = window.innerHeight;
        });

        let lastSpawn = 0;
        window.addEventListener("mousemove", (e) => {
            mouse.x = e.clientX;
            mouse.y = e.clientY;
            mouse.active = true;

            if (cursorGlow && !isCoarsePointer) {
                cursorGlow.style.opacity = "1";
                cursorGlow.style.transform = `translate3d(${e.clientX - 180}px, ${e.clientY - 180}px, 0)`;
            }

            const now = performance.now();
            if (now - lastSpawn > 45 && trailNodes.length < 28) {
                trailNodes.push(new Particle(e.clientX, e.clientY, true));
                lastSpawn = now;
            }
        });

        window.addEventListener("mouseleave", () => {
            mouse.active = false;
            if (cursorGlow) cursorGlow.style.opacity = "0";
        });

        function connectNodes(listA, listB, maxDist, lineColor, maxAlpha) {
            for (let i = 0; i < listA.length; i++) {
                for (let j = i + 1; j < listB.length; j++) {
                    const a = listA[i];
                    const b = listB[j];
                    const dx = a.x - b.x;
                    const dy = a.y - b.y;
                    const dist = Math.hypot(dx, dy);
                    if (dist < maxDist) {
                        const alpha = (1 - dist / maxDist) * maxAlpha * Math.min(a.life, b.life, 1);
                        ctx.beginPath();
                        ctx.strokeStyle = lineColor;
                        ctx.globalAlpha = Math.max(0, alpha);
                        ctx.lineWidth = 0.85;
                        ctx.moveTo(a.x, a.y);
                        ctx.lineTo(b.x, b.y);
                        ctx.stroke();
                        ctx.globalAlpha = 1;
                    }
                }
            }
        }

        function animate() {
            ctx.clearRect(0, 0, width, height);

            // Update & gambar partikel latar
            for (const p of particles) {
                p.update();
                p.draw();
            }

            // Update & gambar jejak kursor
            for (let i = trailNodes.length - 1; i >= 0; i--) {
                const t = trailNodes[i];
                t.update();
                if (t.life <= 0) {
                    trailNodes.splice(i, 1);
                } else {
                    t.draw();
                }
            }

            // Garis konstelasi antar partikel
            connectNodes(particles, particles, 125, "#00f3ff", 0.22);
            connectNodes(trailNodes, trailNodes, 110, "#ff00ea", 0.35);

            // Garis dari kursor ke partikel sekitar
            if (mouse.active) {
                for (const p of particles) {
                    const dist = Math.hypot(mouse.x - p.x, mouse.y - p.y);
                    if (dist < 165) {
                        ctx.beginPath();
                        ctx.strokeStyle = "#00ff9d";
                        ctx.globalAlpha = (1 - dist / 165) * 0.45;
                        ctx.lineWidth = 1;
                        ctx.moveTo(mouse.x, mouse.y);
                        ctx.lineTo(p.x, p.y);
                        ctx.stroke();
                        ctx.globalAlpha = 1;
                    }
                }
            }

            requestAnimationFrame(animate);
        }

        animate();
    }

    // 3. Pengalih Bahasa ID / EN (Tersimpan di localStorage)
    const translations = {
        id: {
            nav_tools: "Alat Audit",
            nav_learn: "Panduan & Kamus",
            nav_compare: "Bandingkan",
            hero_badge: "Audit Keamanan Web Pasif & Ramah Pemula",
            hero_subtitle: "Cek kesehatan keamanan website Anda dalam hitungan detik: enkripsi HTTPS, perlindungan anti-hacker (Security Headers), keamanan cookie, hingga skor Grade A–F yang mudah dipahami siapa saja.",
            btn_scan: "MULAI CEK KEAMANAN",
            preset_label: "Coba cepat:",
            stat_logs: "Total Audit Tersimpan",
            stat_vectors: "Parameter Pemeriksaan",
            stat_shield: "Keamanan Scanner",
            history_title: "RIWAYAT PEMERIKSAAN TERBARU",
            search_placeholder: "Cari alamat website...",
            filter_all_grades: "Semua Grade",
            back_home: "Kembali ke Beranda",
            compare_btn: "Bandingkan",
            rescan_btn: "Scan Ulang",
            print_pdf: "Cetak / PDF",
            delete_btn: "Hapus",
            verdict_title: "Kesimpulan Mudah Dipahami",
            simple_toggle: "Mode Penjelasan",
            mode_easy: "Bahasa Awam",
            mode_tech: "Teknis IT",
            guide_title: "Panduan & Kamus Istilah Keamanan",
            footer_note: "Gunakan hanya untuk mengecek keamanan website milik sendiri atau yang sudah diberi izin."
        },
        en: {
            nav_tools: "Audit Tools",
            nav_learn: "Guide & Glossary",
            nav_compare: "Compare",
            hero_badge: "Passive & Beginner-Friendly Web Security Auditor",
            hero_subtitle: "Check any website's security posture in seconds: SSL/TLS encryption, HTTP Security Headers, Cookie & CORS safety, plus a clear A–F grade anyone can understand.",
            btn_scan: "START SECURITY SCAN",
            preset_label: "Quick test:",
            stat_logs: "Saved Audit Logs",
            stat_vectors: "Security Vectors",
            stat_shield: "Scanner Protection",
            history_title: "RECENT TELEMETRY LOGS",
            search_placeholder: "Search website URL...",
            filter_all_grades: "All Grades",
            back_home: "Back to Command Center",
            compare_btn: "Compare",
            rescan_btn: "Rescan",
            print_pdf: "Print / PDF",
            delete_btn: "Delete",
            verdict_title: "Plain-Language Summary",
            simple_toggle: "Explanation Mode",
            mode_easy: "Beginner Friendly",
            mode_tech: "Technical",
            guide_title: "Security Guide & Glossary",
            footer_note: "Use only for legal security audits on websites you own or have explicit permission to test."
        }
    };

    function applyLanguage(lang) {
        const dict = translations[lang] || translations.id;
        localStorage.setItem("nexus_lang", lang);

        document.querySelectorAll("[data-i18n]").forEach((el) => {
            const key = el.getAttribute("data-i18n");
            if (dict[key]) el.textContent = dict[key];
        });

        document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
            const key = el.getAttribute("data-i18n-placeholder");
            if (dict[key]) el.setAttribute("placeholder", dict[key]);
        });

        document.querySelectorAll(".lang-btn").forEach((btn) => {
            const active = btn.getAttribute("data-lang") === lang;
            btn.classList.toggle("bg-cyan-500", active);
            btn.classList.toggle("text-black", active);
            btn.classList.toggle("font-bold", active);
            btn.classList.toggle("text-slate-400", !active);
        });
    }

    const savedLang = localStorage.getItem("verisec_lang") || "id";
    applyLanguage(savedLang);

    document.querySelectorAll(".lang-btn").forEach((btn) => {
        btn.addEventListener("click", () => applyLanguage(btn.getAttribute("data-lang")));
    });

    // 4. Mobile Navigation Drawer
    const mobileMenuBtn = document.getElementById("mobileMenuBtn");
    const mobileMenu = document.getElementById("mobileMenu");
    if (mobileMenuBtn && mobileMenu) {
        mobileMenuBtn.addEventListener("click", () => {
            mobileMenu.classList.toggle("hidden");
        });
    }

    // 5. Modal Panduan & Kamus Istilah
    const guideModal = document.getElementById("guideModal");
    window.openGuideModal = function () {
        if (guideModal) {
            guideModal.classList.remove("hidden");
            guideModal.classList.add("flex");
            if (mobileMenu) mobileMenu.classList.add("hidden");
        }
    };
    window.closeGuideModal = function () {
        if (guideModal) {
            guideModal.classList.add("hidden");
            guideModal.classList.remove("flex");
        }
    };
    if (guideModal) {
        guideModal.addEventListener("click", (e) => {
            if (e.target === guideModal) window.closeGuideModal();
        });
    }
})();

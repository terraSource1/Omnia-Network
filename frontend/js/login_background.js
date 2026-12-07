// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Network - Login Animated Background
 * Procedural cybersecurity network drawn on a canvas behind the login card.
 * Seamless 30 s loop, capped at 30 fps, a single still frame with prefers-reduced-motion.
 */

(function () {
    const LOOP_SECONDS = 30;
    const FRAME_MS = 1000 / 30;
    const LINE_SPACING = 48;
    const TEXT_MARGIN = 60;
    const COLUMN_X = [0.03, 0.13, 0.23, 0.68, 0.78, 0.88];
    const COLUMN_MIN_GAP = 190;

    const SNIPPETS = [
        'TLS_AES_256_GCM_SHA384', '0x7F4A9C2E :: AUTH_OK', 'SYN_ACK [PORT:443]',
        'SHA256:9f86d081884c7d65', 'ZERO_TRUST_POLICY: ENFORCED', 'PACKET_INSPECT: CLEAN',
        'ECDH_P384_KEY_EXCHANGE', 'SOC_TELEMETRY_SYNC_OK', 'IPSEC_TUNNEL_ACTIVE'
    ];

    // Integer frequencies (fx, fy) keep every node path periodic over one loop.
    const nodes = Array.from({ length: 48 }, (_, i) => ({
        bx: ((i * 1.6180339) % 1 - 0.5) * 2.0,
        by: (i / 48 - 0.5) * 1.8,
        rx: 0.05 + (i % 5) * 0.015,
        ry: 0.05 + (i % 4) * 0.018,
        fx: (i % 2 === 0 ? 1 : -1),
        fy: (i % 3 === 0 ? 2 : 1),
        px: i * 1.1,
        py: i * 2.1,
        hub: i % 6 === 0
    }));

    const canvas = document.createElement('canvas');
    canvas.setAttribute('aria-hidden', 'true');
    canvas.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;z-index:0;pointer-events:none;background:#060916;';
    document.body.prepend(canvas);
    // Set here, not in login.html: that file is frozen byte for byte by the parity tests.
    const card = document.querySelector('.login-container');
    if (card) {
        card.style.position = 'relative';
        card.style.zIndex = '1';
    }
    const ctx = canvas.getContext('2d');

    let width = 0;
    let height = 0;

    function resize() {
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        width = window.innerWidth;
        height = window.innerHeight;
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
        // Draw in CSS pixels so font sizes and strokes do not shrink on HiDPI screens.
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function drawBackdrop() {
        const g = ctx.createLinearGradient(0, 0, width, height);
        g.addColorStop(0, '#060916');
        g.addColorStop(0.6, '#080d21');
        g.addColorStop(1, '#040711');
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, width, height);
    }

    function drawCodeColumns(u) {
        // The scroll period equals the wrap length and lines are spaced evenly
        // over it, so a wrap moves every line by exactly one period (invisible).
        const period = height + 2 * TEXT_MARGIN;
        const lineCount = Math.max(1, Math.round(period / LINE_SPACING));
        const spacing = period / lineCount;
        ctx.font = '12px "JetBrains Mono", monospace';
        ctx.fillStyle = 'rgba(0, 168, 255, 0.08)';
        let lastX = -Infinity;
        COLUMN_X.forEach((fx, c) => {
            // Skip columns that would overlap the previous one on narrow screens.
            if (fx * width - lastX < COLUMN_MIN_GAP) return;
            lastX = fx * width;
            const speed = (c % 2) + 1;
            const scroll = ((u * speed + c * 0.17) % 1) * period;
            for (let l = 0; l < lineCount; l++) {
                const y = ((l * spacing + scroll) % period) - TEXT_MARGIN;
                ctx.fillText(SNIPPETS[(c + l) % SNIPPETS.length], fx * width, y);
            }
        });
    }

    function drawNetwork(tau) {
        const cx = width / 2;
        const cy = height / 2;
        const pts = nodes.map(n => ({
            x: cx + (n.bx + Math.cos(tau * n.fx + n.px) * n.rx) * (width * 0.5),
            y: cy + (n.by + Math.sin(tau * n.fy + n.py) * n.ry) * (height * 0.5),
            hub: n.hub
        }));

        const maxD = Math.min(width, height) * 0.22;
        for (let i = 0; i < pts.length; i++) {
            for (let j = i + 1; j < pts.length; j++) {
                const d = Math.hypot(pts[i].x - pts[j].x, pts[i].y - pts[j].y);
                if (d < maxD) {
                    ctx.strokeStyle = 'rgba(0, 148, 255, ' + ((1 - d / maxD) * 0.22) + ')';
                    ctx.beginPath();
                    ctx.moveTo(pts[i].x, pts[i].y);
                    ctx.lineTo(pts[j].x, pts[j].y);
                    ctx.stroke();
                }
            }
            ctx.fillStyle = pts[i].hub ? 'rgba(56, 232, 255, 0.75)' : 'rgba(0, 148, 255, 0.5)';
            ctx.beginPath();
            ctx.arc(pts[i].x, pts[i].y, pts[i].hub ? 3.2 : 1.8, 0, Math.PI * 2);
            ctx.fill();
        }
    }

    function drawVignette() {
        // Darkens the centre so the login card stays readable.
        const cx = width / 2;
        const cy = height / 2;
        const vig = ctx.createRadialGradient(cx, cy, 40, cx, cy, Math.min(width, height) * 0.45);
        vig.addColorStop(0, 'rgba(6, 9, 22, 0.62)');
        vig.addColorStop(1, 'rgba(6, 9, 22, 0)');
        ctx.fillStyle = vig;
        ctx.fillRect(0, 0, width, height);
    }

    function drawFrame(u) {
        drawBackdrop();
        drawCodeColumns(u);
        drawNetwork(u * Math.PI * 2);
        drawVignette();
    }

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const start = performance.now();
    let lastFrame = -Infinity;

    function loopPosition(now) {
        return (((now - start) / 1000) % LOOP_SECONDS) / LOOP_SECONDS;
    }

    function tick(now) {
        if (now - lastFrame >= FRAME_MS) {
            lastFrame = now;
            drawFrame(loopPosition(now));
        }
        requestAnimationFrame(tick);
    }

    window.addEventListener('resize', () => {
        resize();
        drawFrame(reducedMotion ? 0 : loopPosition(performance.now()));
    });
    resize();

    if (reducedMotion) {
        drawFrame(0);
    } else {
        requestAnimationFrame(tick);
    }
})();

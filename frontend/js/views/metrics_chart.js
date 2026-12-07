// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoring: a small canvas line chart (no library) for the free charts view.
//
//   Omnia.metricsChart.draw(canvas, series, { from, to, emptyText })
//     series: [{ points: [[ts, avg, min, max], ...] }, ...]  (ts in Unix seconds, oldest first)
//     Every series is a line in Omnia.metricsChart.color(index); when a point's min and max differ
//     a light band shows them. All series share one time axis and one value axis.
//   Omnia.metricsChart.color(index)  the line colour of series `index` (for the legend)
//
// Only numbers are drawn; text on the canvas is axis labels made here and `emptyText`.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)


(function() {
    const PALETTE = ['#2563eb', '#dc2626', '#16a34a', '#d97706', '#7c3aed', '#0891b2', '#db2777', '#4b5563'];
    const PAD = { left: 56, right: 16, top: 14, bottom: 30 };
    const Y_TICKS = 5;
    const X_TICKS = 6;
    const GAP_FACTOR = 3; // a gap wider than 3x the usual step breaks the line

    function color(index) {
        return PALETTE[Math.abs(index) % PALETTE.length];
    }

    function niceStep(range, ticks) {
        const raw = range / Math.max(1, ticks);
        const magnitude = Math.pow(10, Math.floor(Math.log10(raw)));
        const residual = raw / magnitude;
        const nice = residual >= 5 ? 10 : residual >= 2 ? 5 : residual >= 1 ? 2 : 1;
        return nice * magnitude;
    }

    function formatValue(value) {
        const abs = Math.abs(value);
        if (abs >= 1e9) return (value / 1e9).toFixed(1) + 'G';
        if (abs >= 1e6) return (value / 1e6).toFixed(1) + 'M';
        if (abs >= 1e4) return (value / 1e3).toFixed(1) + 'k';
        if (abs >= 100 || value === Math.round(value)) return String(Math.round(value));
        return value.toFixed(abs >= 1 ? 1 : 3);
    }

    function formatTime(ts, range) {
        const date = new Date(ts * 1000);
        const lang = window.currentLang || undefined;
        try {
            if (range > 2 * 86400) return date.toLocaleDateString(lang, { day: '2-digit', month: '2-digit' });
            return date.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit' });
        } catch (e) {
            return date.toISOString().slice(range > 2 * 86400 ? 5 : 11, range > 2 * 86400 ? 10 : 16);
        }
    }

    function valueRange(series) {
        let min = Infinity;
        let max = -Infinity;
        series.forEach(s => (s.points || []).forEach(p => {
            const lo = Number.isFinite(p[2]) ? p[2] : p[1];
            const hi = Number.isFinite(p[3]) ? p[3] : p[1];
            if (Number.isFinite(lo)) min = Math.min(min, lo);
            if (Number.isFinite(hi)) max = Math.max(max, hi);
        }));
        if (!Number.isFinite(min)) return null;
        if (min === max) {
            const pad = Math.abs(min) > 0 ? Math.abs(min) * 0.1 : 1;
            return { min: min - pad, max: max + pad };
        }
        if (min > 0 && min < (max - min) * 0.5) min = 0;
        return { min, max };
    }

    function prepare(canvas) {
        const ratio = window.devicePixelRatio || 1;
        const width = canvas.clientWidth || 600;
        const height = canvas.clientHeight || 280;
        canvas.width = Math.round(width * ratio);
        canvas.height = Math.round(height * ratio);
        const ctx = canvas.getContext('2d');
        ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
        ctx.clearRect(0, 0, width, height);
        return { ctx, width, height };
    }

    function usualStep(points) {
        if (points.length < 2) return Infinity;
        const steps = [];
        for (let i = 1; i < points.length; i++) steps.push(points[i][0] - points[i - 1][0]);
        steps.sort((a, b) => a - b);
        return steps[Math.floor(steps.length / 2)];
    }

    function drawAxes(ctx, box, from, to, yr, textColor) {
        ctx.strokeStyle = 'rgba(128,128,128,0.25)';
        ctx.fillStyle = textColor;
        ctx.font = '11px sans-serif';
        ctx.lineWidth = 1;
        const yStep = niceStep(yr.max - yr.min, Y_TICKS);
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';
        for (let v = Math.ceil(yr.min / yStep) * yStep; v <= yr.max + yStep * 1e-6; v += yStep) {
            const y = box.y(v);
            ctx.beginPath();
            ctx.moveTo(PAD.left, y);
            ctx.lineTo(box.width - PAD.right, y);
            ctx.stroke();
            ctx.fillText(formatValue(v), PAD.left - 6, y);
        }
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        for (let i = 0; i <= X_TICKS; i++) {
            const ts = from + (to - from) * i / X_TICKS;
            const x = box.x(ts);
            ctx.beginPath();
            ctx.moveTo(x, PAD.top);
            ctx.lineTo(x, box.height - PAD.bottom);
            ctx.stroke();
            ctx.fillText(formatTime(ts, to - from), x, box.height - PAD.bottom + 6);
        }
    }

    function drawSeries(ctx, box, points, lineColor) {
        const gap = usualStep(points) * GAP_FACTOR;
        // min/max band
        ctx.fillStyle = lineColor + '22';
        points.forEach((p, i) => {
            if (!Number.isFinite(p[2]) || !Number.isFinite(p[3]) || p[2] === p[3]) return;
            const next = points[i + 1];
            const x0 = box.x(p[0]);
            const x1 = next && next[0] - p[0] <= gap ? box.x(next[0]) : x0 + 2;
            ctx.fillRect(x0, box.y(p[3]), Math.max(1, x1 - x0), Math.max(1, box.y(p[2]) - box.y(p[3])));
        });
        ctx.strokeStyle = lineColor;
        ctx.lineWidth = 2;
        ctx.beginPath();
        points.forEach((p, i) => {
            const x = box.x(p[0]);
            const y = box.y(p[1]);
            if (i === 0 || p[0] - points[i - 1][0] > gap) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
        });
        ctx.stroke();
        if (points.length === 1) {
            ctx.fillStyle = lineColor;
            ctx.fillRect(box.x(points[0][0]) - 2, box.y(points[0][1]) - 2, 4, 4);
        }
    }

    function draw(canvas, series, opts) {
        if (!canvas || typeof canvas.getContext !== 'function') return;
        const options = opts || {};
        const list = (Array.isArray(series) ? series : []).map(s => ({
            points: (s && Array.isArray(s.points) ? s.points : []).filter(p => Array.isArray(p) && Number.isFinite(p[0]) && Number.isFinite(p[1]))
        }));
        const { ctx, width, height } = prepare(canvas);
        const textColor = getComputedStyle(canvas).color || '#64748b';
        const yr = valueRange(list);
        if (!yr) {
            ctx.fillStyle = textColor;
            ctx.font = '13px sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(String(options.emptyText || ''), width / 2, height / 2);
            return;
        }
        const from = Number.isFinite(options.from) ? options.from : Math.min(...list.flatMap(s => s.points.map(p => p[0])));
        const to = Number.isFinite(options.to) && options.to > from ? options.to : from + 60;
        const plotW = width - PAD.left - PAD.right;
        const plotH = height - PAD.top - PAD.bottom;
        const box = {
            width, height,
            x: ts => PAD.left + (ts - from) / (to - from) * plotW,
            y: v => PAD.top + (1 - (v - yr.min) / (yr.max - yr.min)) * plotH
        };
        drawAxes(ctx, box, from, to, yr, textColor);
        ctx.save();
        ctx.beginPath();
        ctx.rect(PAD.left, PAD.top, plotW, plotH);
        ctx.clip();
        list.forEach((s, i) => drawSeries(ctx, box, s.points, color(i)));
        ctx.restore();
    }

    Omnia.metricsChart = { draw, color, formatValue };
})();

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server page extras (session 20b-srv, part D), shown under the inventory detail of a server
// read over SSH or running the Omnia agent (views/host_inventory_detail.js mounts it with one line):
// - the TLS certificate checks whose host is the server (GET .../extras, service checks of kind
//   "tls"), with the days left the last check measured and a link to the service checks;
// - the listening ports opened and closed between two readings (a new port reachable from outside
//   raised an alert, backend/src/host_inventory/port_watch.rs);
// - links to the log collector searched by the server's names and addresses;
// - for an SSH server, whether the performance reading over SSH runs and how often.
// Every name, host and process comes from the server or its settings: escaped; numbers through Number().
// The detail page re-renders its whole section on every tab change: html() answers from a small
// cache at once and fills its place again when the answer arrives.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const CACHE_MS = 60 * 1000;
    const MAX_CACHED = 20;
    const SOON_DAYS = 14;
    const SLOT_ID = 'srv-extras';
    const EVENT_KEYS = { opened: 'server_extras.ports.opened', closed: 'server_extras.ports.closed' };

    const cache = new Map(); // "kind:id" -> { at, status, data }
    const loading = new Set();

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    const args = values => escapeHTML(JSON.stringify(values));
    const keyOf = (kind, id) => `${kind === 'agent' ? 'agent' : 'ssh'}:${Number(id)}`;

    function when(iso) {
        const d = new Date(String(iso || ''));
        return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
    }

    function whenSecs(secs) {
        const n = Number(secs);
        return Number.isFinite(n) && n > 0 ? new Date(n * 1000).toLocaleString() : '—';
    }

    function endpoint(host, port) {
        const h = String(host || '');
        return `${h.includes(':') ? `[${h}]` : h}:${Number(port) || 0}`;
    }

    // ---- parts -------------------------------------------------------------------------------------
    function expiryCell(c) {
        if (c.days_left === null || c.days_left === undefined) {
            const key = c.error ? 'server_extras.certs.error' : 'server_extras.certs.not_checked';
            return `<span class="srv-extras-badge srv-extras-muted">${esc(t(key))}</span>`;
        }
        const days = Number(c.days_left);
        if (!(days > 0)) return `<span class="srv-extras-badge srv-extras-bad">${esc(t('server_extras.certs.expired'))}</span>`;
        const level = days <= SOON_DAYS ? 'srv-extras-warn' : 'srv-extras-ok';
        return `<span class="srv-extras-badge ${level}">${esc(t('server_extras.certs.days_left', { days: Math.floor(days) }))}</span>`;
    }

    function certificatesHtml(data) {
        const list = Array.isArray(data.certificates) ? data.certificates : [];
        const open = `<button type="button" class="btn" data-on-click="Omnia.serverExtras.openChecks">${esc(t('server_extras.certs.open_checks'))}</button>`;
        if (!list.length) {
            const names = (Array.isArray(data.log_terms) ? data.log_terms : []).join(', ');
            return `<p class="endpoint-muted">${esc(t('server_extras.certs.empty', { names }))}</p>${open}`;
        }
        const head = ['server_extras.certs.col.name', 'server_extras.certs.col.host', 'server_extras.certs.col.expiry', 'server_extras.certs.col.checked']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = list.map(c => `<tr>
                <td>${esc(c.name)}${c.enabled === false ? ` <small class="endpoint-muted">(${esc(t('server_extras.certs.disabled'))})</small>` : ''}</td>
                <td><code>${esc(endpoint(c.host, c.port))}</code></td>
                <td>${expiryCell(c)}</td>
                <td>${esc(whenSecs(c.last_checked_at))}</td>
            </tr>`).join('');
        return `<div class="table-scroll"><table class="data-table hinv-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>${open}`;
    }

    function portsHtml(data) {
        const list = Array.isArray(data.port_events) ? data.port_events : [];
        if (!list.length) return `<p class="endpoint-muted">${esc(t('server_extras.ports.empty'))}</p>`;
        const head = ['server_extras.ports.col.when', 'server_extras.ports.col.change', 'server_extras.ports.col.port', 'server_extras.ports.col.process']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = list.map(e => {
            const opened = e.event === 'opened';
            const label = EVENT_KEYS[e.event] ? t(EVENT_KEYS[e.event]) : String(e.event || '');
            const alerted = e.alerted ? ` <small class="endpoint-muted">${esc(t('server_extras.ports.alerted'))}</small>` : '';
            return `<tr>
                <td>${esc(when(e.at))}</td>
                <td><span class="srv-extras-badge ${opened ? 'srv-extras-warn' : 'srv-extras-muted'}">${esc(label)}</span>${alerted}</td>
                <td><code>${esc(e.proto)}/${esc(Number(e.port) || 0)}</code></td>
                <td>${e.process ? esc(e.process) : '—'}</td>
            </tr>`;
        }).join('');
        return `<div class="table-scroll"><table class="data-table hinv-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function logsHtml(data) {
        const terms = Array.isArray(data.log_terms) ? data.log_terms : [];
        if (!terms.length) return '';
        const links = terms.map(term => `<button type="button" class="btn" data-on-click="Omnia.serverExtras.openLogs" data-args="${args([String(term)])}">${esc(term)}</button>`).join(' ');
        return `<p class="endpoint-muted">${esc(t('server_extras.logs.text'))}</p><div class="endpoint-actions">${links}</div>`;
    }

    function perfHtml(data) {
        const p = data.perf;
        if (!p || typeof p !== 'object') return '';
        const text = p.enabled ? t('server_extras.perf.on', { minutes: Number(p.interval_minutes) || 0 }) : t('server_extras.perf.off');
        return `<p class="endpoint-muted srv-extras-perf">${esc(text)}</p>`;
    }

    function render(entry) {
        if (!entry || entry.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (entry.status === 'forbidden') return `<p class="endpoint-muted">🔒 ${esc(t('server_extras.no_access'))}</p>`;
        if (entry.status !== 'ok' || !entry.data) return `<p class="endpoint-bad" role="alert">${esc(t('server_extras.load_error'))}</p>`;
        const d = entry.data;
        return `${perfHtml(d)}
            <div class="srv-extras-grid">
                <div class="srv-extras-card"><h4>🔐 ${esc(t('server_extras.certs.title'))}</h4>${certificatesHtml(d)}</div>
                <div class="srv-extras-card"><h4>🚪 ${esc(t('server_extras.ports.title'))}</h4>${portsHtml(d)}</div>
                <div class="srv-extras-card"><h4>📜 ${esc(t('server_extras.logs.title'))}</h4>${logsHtml(d)}</div>
            </div>`;
    }

    // ---- loading -----------------------------------------------------------------------------------
    function remember(key, entry) {
        cache.delete(key);
        cache.set(key, entry);
        while (cache.size > MAX_CACHED) cache.delete(cache.keys().next().value);
    }

    function fill(key) {
        const slot = typeof document !== 'undefined' && document.getElementById(SLOT_ID);
        if (!slot || slot.getAttribute('data-key') !== key) return;
        slot.innerHTML = render(cache.get(key));
    }

    async function load(kind, id) {
        const key = keyOf(kind, id);
        if (loading.has(key)) return;
        loading.add(key);
        const [k, n] = key.split(':');
        let entry;
        try {
            const res = await Omnia.api.get(`/api/host-inventory/hosts/${k}/${Number(n)}/extras`, { withStatus: true });
            if (res.ok) entry = { status: 'ok', data: res.data || {} };
            else entry = { status: res.status === 403 ? 'forbidden' : 'error' };
        } catch (e) {
            console.debug('Server extras: not loaded', e);
            entry = { status: 'error' };
        }
        loading.delete(key);
        remember(key, Object.assign(entry, { at: Date.now() }));
        fill(key);
    }

    // The section for one server, from the cache; a missing or old entry is (re)loaded.
    function html(kind, id) {
        const n = Number(id);
        if (!Number.isInteger(n) || n <= 0) return '';
        const key = keyOf(kind, n);
        const entry = cache.get(key);
        if (!entry || Date.now() - entry.at > CACHE_MS) Promise.resolve().then(() => load(kind, n));
        return `<section class="srv-extras" aria-live="polite">
                <h3>${esc(t('server_extras.title'))}</h3>
                <div id="${SLOT_ID}" data-key="${esc(key)}">${render(entry || { status: 'loading' })}</div>
            </section>`;
    }

    // ---- links -------------------------------------------------------------------------------------
    async function openLogs(term) {
        const q = String(term || '').trim().slice(0, 100);
        if (!q || typeof window.loadView !== 'function') return;
        await window.loadView('registro-log', t('logs.title'));
        const input = document.getElementById('logs-q');
        if (window.currentActiveView !== 'registro-log' || !input || !Omnia.logs || !Omnia.logs.view) return;
        input.value = q;
        Omnia.logs.view.search();
    }

    function openChecks() {
        if (typeof window.loadView === 'function') window.loadView('metriche', t('server_extras.certs.open_checks'));
    }

    Omnia.serverExtras = { html, load, render, openLogs, openChecks };
})(window);

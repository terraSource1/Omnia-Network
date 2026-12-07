// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia "Services found" (session 20b-conn, part D): the common services Omnia recognised from what
// it already stores (listening ports with their process, installed packages, the services of an
// agent, the web server name the network scan read) and the service checks proposed for them.
// - html(kind, id): the section under the inventory detail of a server (views/host_inventory_detail.js
//   mounts it with one line), from GET /api/host-inventory/hosts/:kind/:id/services;
// - listHtml(): every server with services found, on the Service checks tab
//   (views/metrics_checks.js mounts it with one line), from GET /api/servers/services; empty below
//   the Admin level (Administrator, IT Manager), which alone may read the servers' ports and processes.
// An Admin adds a proposed check with one click: POST /api/service-checks with the proposal's body,
// nothing is ever added by itself. "Already monitored" when a stored check covers a proposal; a
// database reachable from the internet is a warning instead of a proposal.
// Every name, address, process and banner comes from a server: escaped; numbers through Number().
// Both places re-render often: they answer from a small cache at once and fill their slot again
// when the answer arrives.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const CACHE_MS = 60 * 1000;
    const MAX_CACHED = 20;
    const HOST_SLOT = 'svc-disc-host';
    const LIST_SLOT = 'svc-disc-list';
    const LIST_KEY = 'list';
    const NOTE_KEYS = {
        local_only: 'service_discovery.note.local_only', no_address: 'service_discovery.note.no_address',
        not_listening: 'service_discovery.note.not_listening', not_checkable: 'service_discovery.note.not_checkable'
    };
    const KIND_KEYS = { http: 'service_discovery.kind.http', https: 'service_discovery.kind.https', tcp: 'service_discovery.kind.tcp', tls: 'service_discovery.kind.tls' };
    const EVIDENCE_KEYS = {
        process: 'service_discovery.evidence.process', package: 'service_discovery.evidence.package',
        service: 'service_discovery.evidence.service', banner: 'service_discovery.evidence.banner'
    };
    const SOURCE_KEYS = { agent: 'service_discovery.source.agent', ssh: 'service_discovery.source.ssh', scan: 'service_discovery.source.scan' };
    const SAVE_ERROR_CODES = ['invalid_name', 'invalid_kind', 'invalid_host', 'invalid_port', 'invalid_path', 'invalid_interval', 'too_many'];
    const has = (map, key) => Object.prototype.hasOwnProperty.call(map, key);

    const cache = new Map(); // key ("list" or "kind:id") -> { at, status, data }
    const loading = new Set();
    const adding = new Set();

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    const args = values => escapeHTML(JSON.stringify(values));
    const keyOf = (kind, id) => `${kind === 'agent' ? 'agent' : 'ssh'}:${Number(id)}`;
    const isAdmin = () => typeof window.canDo === 'function' && !!window.canDo('admin');
    const kindText = kind => t(has(KIND_KEYS, kind) ? KIND_KEYS[kind] : 'service_discovery.kind.tcp');

    function endpoint(host, port) {
        const h = String(host || '');
        return `${h.includes(':') ? `[${h}]` : h}:${Number(port) || 0}`;
    }

    // ---- parts -------------------------------------------------------------------------------------
    function stateCell(s) {
        if (s.exposed) {
            return `<span class="srv-extras-badge srv-extras-bad" role="alert">⚠️ ${esc(t('service_discovery.exposed'))}</span>
                <small class="endpoint-muted">${esc(t('service_discovery.exposed_hint'))}</small>`;
        }
        if (s.monitored) return `<span class="srv-extras-badge srv-extras-ok">✓ ${esc(t('service_discovery.monitored'))}</span>`;
        if (s.note && has(NOTE_KEYS, s.note)) return `<span class="srv-extras-badge srv-extras-muted">${esc(t(NOTE_KEYS[s.note]))}</span>`;
        return '';
    }

    function proposalHtml(key, hi, si, p, pi) {
        const check = p && p.check ? p.check : {};
        const kind = kindText(check.kind);
        const where = `<code>${esc(endpoint(check.host, check.port))}</code>`;
        if (p.monitored_by !== null && p.monitored_by !== undefined) {
            return `<li><span class="srv-extras-badge srv-extras-ok">✓ ${esc(t('service_discovery.monitored_check', { kind }))}</span> ${where}</li>`;
        }
        if (!isAdmin()) return `<li><span class="endpoint-muted">${esc(t('service_discovery.proposed', { kind }))}</span> ${where}</li>`;
        const busy = adding.has(`${key}|${hi}|${si}|${pi}`) ? ' disabled' : '';
        return `<li><button type="button" class="btn"${busy} data-on-click="Omnia.serviceDiscovery.add" data-args="${args([key, hi, si, pi])}">${esc(t('service_discovery.add', { kind }))}</button> ${where}</li>`;
    }

    function serviceRow(key, hi, s, si) {
        const port = s.port ? `<code>${esc(s.proto)}/${esc(Number(s.port) || 0)}</code>` : '—';
        const binds = Array.isArray(s.binds) && s.binds.length ? `<br><small class="endpoint-muted">${esc(s.binds.join(', '))}</small>` : '';
        const evidence = has(EVIDENCE_KEYS, s.evidence) ? `<small class="endpoint-muted">${esc(t(EVIDENCE_KEYS[s.evidence]))}</small>` : '';
        const seen = s.seen_as ? `<code>${esc(s.seen_as)}</code> ` : '';
        const proposals = Array.isArray(s.proposals) ? s.proposals : [];
        const checks = proposals.length ? `<ul class="svc-disc-checks">${proposals.map((p, pi) => proposalHtml(key, hi, si, p, pi)).join('')}</ul>` : '—';
        return `<tr>
                <td>${esc(s.label)}</td>
                <td>${port}${binds}</td>
                <td>${seen}${evidence}</td>
                <td>${stateCell(s)}</td>
                <td>${checks}</td>
            </tr>`;
    }

    function servicesTable(key, hi, host) {
        const list = Array.isArray(host.services) ? host.services : [];
        const head = ['service_discovery.col.service', 'service_discovery.col.port', 'service_discovery.col.seen', 'service_discovery.col.state', 'service_discovery.col.checks']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = list.map((s, si) => serviceRow(key, hi, s, si)).join('');
        return `<div class="table-scroll"><table class="data-table hinv-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function failure(entry) {
        if (!entry || entry.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (entry.status === 'forbidden') return `<p class="endpoint-muted">🔒 ${esc(t('service_discovery.no_access'))}</p>`;
        if (entry.status !== 'ok' || !entry.data) return `<p class="endpoint-bad" role="alert">${esc(t('service_discovery.load_error'))}</p>`;
        return '';
    }

    function exposedLine(count) {
        const n = Number(count) || 0;
        return n > 0 ? `<p class="endpoint-bad" role="alert">⚠️ ${esc(t('service_discovery.exposed_summary', { count: n }))}</p>` : '';
    }

    function renderHost(key, entry) {
        const fail = failure(entry);
        if (fail) return fail;
        const host = entry.data;
        if (!Array.isArray(host.services) || !host.services.length) return `<p class="endpoint-muted">${esc(t('service_discovery.empty'))}</p>`;
        return `${exposedLine(host.exposed)}${servicesTable(key, 0, host)}`;
    }

    function renderList(entry) {
        const fail = failure(entry);
        if (fail) return fail;
        const hosts = Array.isArray(entry.data.hosts) ? entry.data.hosts : [];
        if (!hosts.length) return `<p class="endpoint-muted">${esc(t('service_discovery.list_empty'))}</p>`;
        const exposed = hosts.reduce((sum, h) => sum + (Number(h.exposed) || 0), 0);
        const blocks = hosts.map((h, hi) => {
            const source = has(SOURCE_KEYS, h.kind) ? t(SOURCE_KEYS[h.kind]) : '';
            const address = h.address && h.address !== h.name ? ` · ${esc(h.address)}` : '';
            return `<div class="srv-extras-card"><h4>🖥️ ${esc(h.name)} <small class="endpoint-muted">${esc(source)}${address}</small></h4>${servicesTable(LIST_KEY, hi, h)}</div>`;
        }).join('');
        const truncated = entry.data.truncated ? `<p class="endpoint-muted">${esc(t('service_discovery.truncated'))}</p>` : '';
        return `${exposedLine(exposed)}<div class="svc-disc-hosts">${blocks}</div>${truncated}`;
    }

    // ---- loading -----------------------------------------------------------------------------------
    function remember(key, entry) {
        cache.delete(key);
        cache.set(key, entry);
        while (cache.size > MAX_CACHED) cache.delete(cache.keys().next().value);
    }

    function fill(key) {
        const slot = typeof document !== 'undefined' && document.getElementById(key === LIST_KEY ? LIST_SLOT : HOST_SLOT);
        if (!slot || slot.getAttribute('data-key') !== key) return;
        slot.innerHTML = key === LIST_KEY ? renderList(cache.get(key)) : renderHost(key, cache.get(key));
    }

    function urlOf(key) {
        if (key === LIST_KEY) return '/api/servers/services';
        const [kind, id] = key.split(':');
        return `/api/host-inventory/hosts/${kind === 'agent' ? 'agent' : 'ssh'}/${Number(id)}/services`;
    }

    async function load(key) {
        if (loading.has(key)) return;
        loading.add(key);
        let entry;
        try {
            const res = await Omnia.api.get(urlOf(key), { withStatus: true });
            if (res.ok) entry = { status: 'ok', data: res.data || {} };
            else entry = { status: res.status === 403 ? 'forbidden' : 'error' };
        } catch (e) {
            console.debug('Services found: not loaded', e);
            entry = { status: 'error' };
        }
        loading.delete(key);
        remember(key, Object.assign(entry, { at: Date.now() }));
        fill(key);
    }

    function cached(key) {
        const entry = cache.get(key);
        if (!entry || Date.now() - entry.at > CACHE_MS) Promise.resolve().then(() => load(key));
        return entry || { status: 'loading' };
    }

    // The section of one server, from the cache; a missing or old entry is (re)loaded.
    function html(kind, id) {
        const n = Number(id);
        if (!Number.isInteger(n) || n <= 0) return '';
        const key = keyOf(kind, n);
        return `<section class="srv-extras" aria-live="polite">
                <h3>🧭 ${esc(t('service_discovery.title'))}</h3>
                <p class="endpoint-muted">${esc(t('service_discovery.intro'))}</p>
                <div id="${HOST_SLOT}" data-key="${esc(key)}">${renderHost(key, cached(key))}</div>
            </section>`;
    }

    // Every server with services found, for the Service checks tab.
    function listHtml() {
        if (!isAdmin()) return '';
        return `<section class="srv-extras" aria-live="polite">
                <h3>🧭 ${esc(t('service_discovery.list_title'))}</h3>
                <p class="endpoint-muted">${esc(t('service_discovery.intro'))}</p>
                <div id="${LIST_SLOT}" data-key="${LIST_KEY}">${renderList(cached(LIST_KEY))}</div>
            </section>`;
    }

    // ---- the one-click add -------------------------------------------------------------------------
    function proposalAt(key, hi, si, pi) {
        const entry = cache.get(String(key));
        if (!entry || entry.status !== 'ok' || !entry.data) return null;
        const hosts = key === LIST_KEY ? entry.data.hosts : [entry.data];
        const host = Array.isArray(hosts) ? hosts[Number(hi)] : null;
        const service = host && Array.isArray(host.services) ? host.services[Number(si)] : null;
        const proposal = service && Array.isArray(service.proposals) ? service.proposals[Number(pi)] : null;
        return proposal && proposal.check && typeof proposal.check === 'object' ? proposal : null;
    }

    async function add(key, hi, si, pi) {
        const id = `${key}|${hi}|${si}|${pi}`;
        const proposal = proposalAt(key, hi, si, pi);
        if (!isAdmin() || !proposal || adding.has(id)) return;
        adding.add(id);
        fill(String(key));
        try {
            const { ok, status, data } = await Omnia.api.post('/api/service-checks', proposal.check, { withStatus: true });
            if (ok) showToast(t('service_discovery.added'), 'success');
            else if (status !== 403) {
                const code = data && data.code;
                showToast(t(SAVE_ERROR_CODES.includes(code) ? `metrics.error.${code}` : 'service_discovery.add_error'), 'error', 5000);
            }
        } catch (e) {
            console.error('Services found: adding failed', e);
            showToast(t('service_discovery.add_error'), 'error', 5000);
        }
        adding.delete(id);
        // every cached answer may now show the new check as monitored
        const keys = [...cache.keys()];
        cache.clear();
        if (key === LIST_KEY && Omnia.metricsChecks && typeof Omnia.metricsChecks.reload === 'function') Omnia.metricsChecks.reload();
        for (const k of keys) {
            const slot = typeof document !== 'undefined' && document.getElementById(k === LIST_KEY ? LIST_SLOT : HOST_SLOT);
            if (slot && slot.getAttribute('data-key') === k) await load(k);
        }
    }

    Omnia.serviceDiscovery = { html, listHtml, add, load };
})(window);

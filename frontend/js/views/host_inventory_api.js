// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server inventory (session 19f): the one place that knows the /api/host-inventory/ paths
// and the field names of their answers. The pages (ssh_hosts.js, ssh_host_form.js,
// host_inventory_list.js, host_inventory_detail.js) read only the shapes returned here, so a
// renamed field is fixed in this file alone. Every string kept here still comes from a scanned
// server (attacker data): the pages escape it; numbers go through num().
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // literal paths (the API path check reads them as written); ids are appended with '/' + id
    const SSH_HOSTS = '/api/host-inventory/ssh-hosts';
    const SSH_KEY = '/api/host-inventory/ssh-key';
    const SSH_SETTINGS = '/api/host-inventory/ssh-settings';
    const HOSTS = '/api/host-inventory/hosts';
    const PAGE_SIZE = 100;

    // fixed error codes of a collection or a test (part A), literal key table
    const ERROR_KEYS = {
        unreachable: 'ssh_inventory.error.unreachable', auth_failed: 'ssh_inventory.error.auth_failed',
        host_key_unknown: 'ssh_inventory.error.host_key_unknown', host_key_changed: 'ssh_inventory.error.host_key_changed',
        timeout: 'ssh_inventory.error.timeout', not_supported: 'ssh_inventory.error.not_supported',
        output_too_large: 'ssh_inventory.error.output_too_large', local_error: 'ssh_inventory.error.local_error',
        // finer codes of "Test connection" and the account check (session 20a-ssh)
        port_closed: 'ssh_inventory.error.port_closed', no_ssh_banner: 'ssh_inventory.error.no_ssh_banner',
        auth_refused: 'ssh_inventory.error.auth_refused', account_locked_or_missing: 'ssh_inventory.error.account_locked_or_missing',
        invalid_from: 'ssh_inventory.error.invalid_from',
        // refusals of the test, accept-key, collect and settings actions (part A)
        fingerprint_mismatch: 'ssh_inventory.error.fingerprint_mismatch', no_pending_key: 'ssh_inventory.error.no_pending_key',
        fingerprint_required: 'ssh_inventory.error.fingerprint_required', already_collecting: 'ssh_inventory.error.already_collecting',
        too_many_collections: 'ssh_inventory.error.too_many_collections', ssh_inventory_disabled: 'ssh_inventory.error.ssh_inventory_disabled',
        invalid_interval: 'ssh_inventory.error.invalid_interval', host_not_found: 'ssh_inventory.error.host_not_found'
    };
    // what to check for a failure of "Test connection" (session 20a-ssh), literal key table
    const HINT_KEYS = {
        port_closed: 'ssh_inventory.hint.port_closed', no_ssh_banner: 'ssh_inventory.hint.no_ssh_banner',
        auth_refused: 'ssh_inventory.hint.auth_refused', account_locked_or_missing: 'ssh_inventory.hint.account_locked_or_missing'
    };
    // refusals of the host form (part A), literal key table
    const FORM_ERROR_KEYS = {
        invalid_name: 'ssh_inventory.form.error.invalid_name', invalid_address: 'ssh_inventory.form.error.invalid_address',
        invalid_port: 'ssh_inventory.form.error.invalid_port', invalid_username: 'ssh_inventory.form.error.invalid_username',
        password_required: 'ssh_inventory.form.error.password_required', invalid_password: 'ssh_inventory.form.error.invalid_password',
        too_many_hosts: 'ssh_inventory.form.error.too_many_hosts', duplicate_host: 'ssh_inventory.form.error.duplicate_host',
        root_not_allowed: 'ssh_inventory.form.error.root_not_allowed', invalid_auth: 'ssh_inventory.form.error.invalid_auth',
        invalid_enabled: 'ssh_inventory.form.error.invalid_enabled', invalid_from: 'ssh_inventory.error.invalid_from'
    };

    // refusals of the read API (part C): {detail, code}; 404 not_found is "no such host or never collected"
    const REFUSAL_KEYS = {
        not_found: 'host_inventory.error.not_found', bad_kind: 'host_inventory.error.bad_kind', storage: 'host_inventory.error.storage'
    };
    // origins of a security update with a meaning of their own (parse.rs), literal key table
    const ORIGIN_KEYS = { 'alpine-any-update': 'host_inventory.origin.alpine_any_update' };

    function num(value) {
        const n = Number(value);
        return value === null || value === undefined || value === '' || !Number.isFinite(n) ? null : n;
    }

    function text(value) {
        return value === null || value === undefined ? '' : String(value);
    }

    function list(value) {
        return Array.isArray(value) ? value : [];
    }

    function obj(value) {
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    }

    /// RFC 3339 text or seconds since 1970 → a local date, '—' when missing.
    function when(value) {
        if (value === null || value === undefined || value === '') return '—';
        const secs = num(value);
        const date = secs !== null ? new Date(secs * 1000) : new Date(String(value));
        return Number.isNaN(date.getTime()) || date.getTime() <= 0 ? '—' : date.toLocaleString(window.currentLang || undefined);
    }

    function errorText(code) {
        return code ? t(ERROR_KEYS[code] || 'ssh_inventory.error.unknown') : '';
    }

    function hintText(code) {
        return HINT_KEYS[code] ? t(HINT_KEYS[code]) : '';
    }

    function refusalText(code) {
        return t(REFUSAL_KEYS[code] || 'host_inventory.load_error');
    }

    function isKnownError(code) {
        return Object.prototype.hasOwnProperty.call(ERROR_KEYS, String(code));
    }

    function formErrorText(code) {
        return t(FORM_ERROR_KEYS[code] || 'ssh_inventory.form.save_error');
    }

    // ---- shapes -----------------------------------------------------------------------------------
    // GET /api/host-inventory/ssh-hosts → { hosts: [...], settings: {...} }
    function sshHost(raw) {
        const h = obj(raw);
        return {
            id: num(h.id), name: text(h.name), address: text(h.address), port: num(h.port) || 22,
            username: text(h.username), auth: h.auth === 'password' ? 'password' : 'key',
            passwordSet: h.password_set === true, enabled: h.enabled !== false && h.enabled !== 0,
            pinnedSha256: text(h.host_key_sha256), pendingSha256: text(h.pending_host_key_sha256),
            lastCollectedAt: h.last_collected_at || null, lastError: h.last_error ? text(h.last_error) : '',
            collecting: h.collecting === true, from: text(h.from_address)
        };
    }

    function sshSettings(raw) {
        if (!raw || typeof raw !== 'object') return null;
        return { enabled: raw.enabled !== false, intervalMinutes: num(raw.interval_minutes) || 360, envEnabled: raw.env_enabled !== false, from: text(raw.from),
            // session 20b-srv: the light performance reading over SSH
            perfEnabled: raw.perf_enabled !== false, perfIntervalMinutes: num(raw.perf_interval_minutes) || 5 };
    }

    function sshHostBody(form) {
        const body = { name: form.name, address: form.address, port: form.port, username: form.username, auth: form.auth, enabled: form.enabled };
        if (form.auth === 'password' && form.password) body.password = form.password;
        // the address the server sees Omnia from: sent only when set from the preparation panel
        if (form.from !== undefined) body.from = String(form.from);
        return body;
    }

    // GET /api/host-inventory/ssh-key?from= → the public key, its fingerprint, the authorized_keys
    // line and the preparation block per family for that address list
    function sshKey(raw) {
        const k = obj(raw);
        const prepare = obj(k.prepare);
        return {
            publicKey: text(k.public_key), fingerprint: text(k.fingerprint), authorizedKeysLine: text(k.authorized_keys_line),
            from: text(k.from), defaultFrom: text(k.default_from), detectedIp: text(k.omnia_ip), account: text(k.account) || 'omnia-inventory',
            prepare: { debian: text(prepare.debian), rhel: text(prepare.rhel), alpine: text(prepare.alpine) }
        };
    }

    // POST .../ssh-hosts/:id/test → what ssh-keyscan read and how it compares with the pinned key
    function testResult(raw) {
        const r = obj(raw);
        const state = ['pinned', 'unknown', 'changed'].includes(r.key_state) ? r.key_state : 'unknown';
        return { ok: r.ok === true, fingerprint: text(r.fingerprint), keyState: state, error: r.error ? text(r.error) : '' };
    }

    // GET /api/host-inventory/hosts → {hosts, total}: both kinds with their counts; SSH rows add
    // address, port, enabled, last_collected_at; agent rows os (family), last_seen (secs), revoked
    function inventoryHost(raw) {
        const h = obj(raw);
        const kind = h.kind === 'agent' ? 'agent' : 'ssh';
        const os = [h.os_name || h.os_id, h.os_version].filter(Boolean).map(text).join(' ');
        return {
            kind, id: num(h.id), name: text(h.name), os: os || text(h.os),
            address: kind === 'ssh' && h.address ? `${text(h.address)}:${num(h.port) || 22}` : '',
            enabled: h.enabled !== false, revoked: h.revoked === true, lastSeen: h.last_seen || null,
            collectedAt: h.collected_at || h.last_collected_at || null, lastError: h.last_error ? text(h.last_error) : '',
            packages: num(h.packages) || 0, ports: num(h.ports) || 0, connections: num(h.connections) || 0,
            securityUpdates: num(h.security_updates) || 0, findings: num(h.findings) || 0, kev: num(h.kev) || 0,
            critical: num(h.critical) || 0, possibleFalsePositives: num(h.possible_false_positives) || 0
        };
    }

    function port(raw) {
        const p = obj(raw);
        return { proto: text(p.proto), addr: text(p.addr), port: num(p.port), process: p.process ? text(p.process) : '', pid: num(p.pid) };
    }

    function connection(raw) {
        const c = obj(raw);
        return {
            proto: text(c.proto), local: text(c.local_addr), localPort: num(c.local_port),
            remote: text(c.remote_addr), remotePort: num(c.remote_port), state: text(c.state),
            process: c.process ? text(c.process) : '', pid: num(c.pid)
        };
    }

    function finding(raw) {
        const f = obj(raw);
        return {
            cve: text(f.cve_id), product: text(f.product), version: text(f.version), severity: text(f.severity).toUpperCase(),
            cvss: num(f.cvss), kev: f.kev === true || f.kev === 1, fixed: text(f.fixed), summary: text(f.summary),
            maybePatched: f.distro_may_have_patched === true || f.distro_may_have_patched === 1
        };
    }

    // public server checks (session 20a-net): the fixed ids and severities of server_checks.rs;
    // null when never read. subject is server text (escape it); fix is Omnia's own command.
    const CHECK_SEVERITIES = ['high', 'medium', 'low'];
    function serverChecks(raw) {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
        const toFix = list(raw.to_fix).map(obj).map(f => ({
            check: text(f.check), severity: CHECK_SEVERITIES.includes(f.severity) ? f.severity : 'low', subject: text(f.subject), fix: text(f.fix)
        }));
        return { toFix, notChecked: list(raw.not_checked).map(text) };
    }

    // GET /api/host-inventory/hosts/:kind/:id?q=&page= → meta, one page of packages, the rest
    function detail(raw) {
        const d = obj(raw);
        const meta = obj(d.meta);
        const pkgs = obj(d.packages);
        const total = num(pkgs.total) || 0;
        const findings = list(d.findings).map(finding);
        // already exploited first, the server's order otherwise
        findings.sort((a, b) => Number(b.kev) - Number(a.kev));
        return {
            name: text(d.name || meta.hostname),
            meta: {
                hostname: text(meta.hostname), os: [meta.os_name || meta.os_id, meta.os_version].filter(Boolean).map(text).join(' '),
                collectedAt: meta.collected_at || null, lastError: meta.last_error ? text(meta.last_error) : '',
                packagesTruncated: !!meta.packages_truncated, portsTruncated: !!meta.ports_truncated,
                connectionsTruncated: !!meta.connections_truncated, updatesTruncated: !!meta.updates_truncated
            },
            packages: {
                items: list(pkgs.items).map(p => ({ name: text(p && p.name), version: text(p && p.version), kind: text(p && p.kind) })),
                total, page: Math.max(1, num(pkgs.page) || 1), pages: Math.max(1, Math.ceil(total / (num(pkgs.per_page) || PAGE_SIZE)))
            },
            ports: list(d.ports).map(port),
            connections: list(d.connections).map(connection),
            updates: list(d.security_updates).map(u => {
                const origin = text(u && u.origin);
                return { package: text(u && u.package), installed: text(u && u.installed), available: text(u && u.available), origin, originKey: ORIGIN_KEYS[origin] || '' };
            }),
            findings,
            serverChecks: serverChecks(d.server_checks)
        };
    }

    // ---- requests ---------------------------------------------------------------------------------
    const api = () => Omnia.api;

    async function loadSshHosts() {
        const res = await api().get(SSH_HOSTS, { withStatus: true });
        if (!res.ok) return { status: res.status === 403 ? 'forbidden' : 'error' };
        const data = obj(res.data);
        return { status: 'ok', hosts: list(data.hosts).map(sshHost).filter(h => h.id !== null), settings: sshSettings(data.settings) };
    }

    const saveSshHost = (id, form) => (id ? api().put(SSH_HOSTS + '/' + Number(id), sshHostBody(form)) : api().post(SSH_HOSTS, sshHostBody(form)));
    const removeSshHost = id => api().delete(SSH_HOSTS + '/' + Number(id));
    const testSshHost = async id => testResult(await api().post(SSH_HOSTS + '/' + Number(id) + '/test', {}));
    // the fingerprint the Admin saw is sent back: a key changed in between is refused
    const acceptKey = (id, fingerprint) => api().post(SSH_HOSTS + '/' + Number(id) + '/accept-key', { fingerprint: String(fingerprint) });
    const collectNow = id => api().post(SSH_HOSTS + '/' + Number(id) + '/collect', {});
    const loadSshKey = async from => sshKey(await api().get(from === undefined ? SSH_KEY : SSH_KEY + '?' + new URLSearchParams({ from: String(from) }).toString()));
    const saveSettings = (enabled, minutes, perf) => api().put(SSH_SETTINGS, Object.assign({ enabled: !!enabled, interval_minutes: Number(minutes) },
        perf ? { perf_enabled: !!perf.enabled, perf_interval_minutes: Number(perf.minutes) } : {}));
    const saveFrom = from => api().put(SSH_SETTINGS, { from: String(from) });

    async function loadHosts() {
        const res = await api().get(HOSTS, { withStatus: true });
        if (!res.ok) return { status: res.status === 403 ? 'forbidden' : 'error', code: text(obj(res.data).code), hosts: [] };
        return { status: 'ok', hosts: list(obj(res.data).hosts).map(inventoryHost).filter(h => h.id !== null) };
    }

    async function loadDetail(kind, id, query, page) {
        const safeKind = kind === 'agent' ? 'agent' : 'ssh';
        const params = new URLSearchParams({ page: String(Math.max(1, Number(page) || 1)), limit: String(PAGE_SIZE) });
        if (query) params.set('q', String(query).slice(0, 100));
        const res = await api().get(HOSTS + '/' + safeKind + '/' + Number(id) + '?' + params.toString(), { withStatus: true });
        if (!res.ok) return { status: res.status === 403 ? 'forbidden' : res.status === 404 ? 'missing' : 'error', code: text(obj(res.data).code) };
        return { status: 'ok', data: detail(res.data) };
    }

    Omnia.hostInventory = Omnia.hostInventory || {};
    Omnia.hostInventory.api = {
        PAGE_SIZE, num, when, errorText, hintText, isKnownError, formErrorText, refusalText,
        loadSshHosts, saveSshHost, removeSshHost, testSshHost, acceptKey, collectNow, loadSshKey, saveSettings, saveFrom,
        loadHosts, loadDetail,
        // pure shape readers, for the tests
        sshHost, sshHostBody, sshKey, testResult, inventoryHost, detail, serverChecks
    };
})(window);

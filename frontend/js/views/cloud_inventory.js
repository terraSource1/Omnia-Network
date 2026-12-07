// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud: the "Inventory" tab of the Cloud view (cloud_view.js, session 16b, Admin only).
// One sub-tab per resource kind (backend/src/cloud/model.rs KINDS); GET /api/cloud/resources?kind=&account=
// returns the normalised resources: name, provider id, region, the documented fields of that kind in
// `data`, and the device or server agent Omnia already knows for a VM (`linked`). A null field means
// "could not be read", never "fine". Every value comes from a cloud API and is escaped; lists are paged
// in the browser (Omnia.pager). The device link opens the hardware inventory, the agent link the
// agent's vulnerabilities (Omnia.deepLink, kind "agent").
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PAGE = 200;
    const MAX_RULES_SHOWN = 8;
    const WORLD = ['0.0.0.0/0', '::/0', '*', 'Internet', 'any'];

    const state = { body: null, kind: 'vm', data: null, error: false, offset: 0, seq: 0 };

    const ui = () => Omnia.cloud.ui;
    const esc = value => ui().esc(value);
    const view = () => Omnia.cloud.view;
    const d = r => (r && r.data && typeof r.data === 'object' ? r.data : {});

    function num(value) {
        if (value === null || value === undefined || value === '') return '<span class="vuln-muted">—</span>';
        const n = Number(value);
        return Number.isFinite(n) ? esc(n.toLocaleString()) : esc(value);
    }

    function ports(rule) {
        if (rule.protocol === 'all' || rule.protocol === 'icmp') return '';
        const from = rule.port_from;
        const to = rule.port_to;
        if (from === null || from === undefined) return t('cloud.fw.all_ports');
        return Number(from) === Number(to) || to === null || to === undefined ? String(from) : `${from}-${to}`;
    }

    function ruleLine(rule) {
        const sources = Array.isArray(rule.sources) ? rule.sources : [];
        const world = sources.some(s => WORLD.includes(String(s)));
        const what = `${String(rule.protocol || '?').toUpperCase()} ${ports(rule)}`.trim();
        const text = t(rule.direction === 'out' ? 'cloud.fw.rule_out' : 'cloud.fw.rule_in', { what, sources: sources.join(', ') || '—' });
        return `<li class="${world && rule.direction !== 'out' ? 'cloud-bad' : ''}">${esc(text)}</li>`;
    }

    function firewallRules(r) {
        const rules = Array.isArray(d(r).rules) ? d(r).rules.filter(x => x && typeof x === 'object') : [];
        if (!rules.length) return `<span class="vuln-muted">${esc(t('cloud.fw.no_rules'))}</span>`;
        const more = rules.length > MAX_RULES_SHOWN ? `<li class="vuln-muted">${esc(t('cloud.fw.more', { n: rules.length - MAX_RULES_SHOWN }))}</li>` : '';
        return `<ul class="cloud-fw-rules">${rules.slice(0, MAX_RULES_SHOWN).map(ruleLine).join('')}${more}</ul>`;
    }

    function linkedCell(r) {
        const linked = r && r.linked && typeof r.linked === 'object' ? r.linked : null;
        const parts = [];
        const asset = linked ? Number(linked.asset_id) : 0;
        const agent = linked ? Number(linked.agent_id) : 0;
        if (Number.isSafeInteger(asset) && asset > 0) {
            parts.push(`<button type="button" class="vuln-link" data-on-click="Omnia.cloud.inventory.openDevice" data-args="${esc(JSON.stringify([asset]))}">${esc(t('cloud.link.device', { id: asset }))}</button>`);
        }
        if (Number.isSafeInteger(agent) && agent > 0) {
            parts.push(`<button type="button" class="vuln-link" data-on-click="Omnia.cloud.inventory.openAgent" data-args="${esc(JSON.stringify([agent]))}">${esc(t('cloud.link.agent', { id: agent }))}</button>`);
        }
        return parts.length ? parts.join('<br>') : `<span class="vuln-muted">${esc(t('cloud.link.none'))}</span>`;
    }

    // kind -> [[column locale key, cell renderer]] for the fields of that kind
    const FIELDS = {
        vm: [
            ['cloud.field.state', r => ui().textOrDash(d(r).state)],
            ['cloud.field.instance_type', r => ui().textOrDash(d(r).instance_type)],
            ['cloud.field.os', r => `${ui().textOrDash(d(r).os)}${d(r).image ? `<div class="vuln-muted">${esc(d(r).image)}</div>` : ''}`],
            ['cloud.field.public_ips', r => ui().list(d(r).public_ips)],
            ['cloud.field.private_ips', r => ui().list(d(r).private_ips)],
            ['cloud.field.hostname', r => ui().textOrDash(d(r).hostname)],
            ['cloud.field.firewalls', r => ui().list(d(r).firewall_ids)],
            ['cloud.field.linked', linkedCell]
        ],
        public_ip: [
            ['cloud.field.ip', r => ui().textOrDash(d(r).ip)],
            ['cloud.field.attached_to', r => ui().textOrDash(d(r).attached_to)]
        ],
        firewall: [
            ['cloud.field.rules', firewallRules],
            ['cloud.field.attached_to', r => ui().list(d(r).attached_to)]
        ],
        disk: [
            ['cloud.field.encrypted', r => ui().tri(d(r).encrypted, false)],
            ['cloud.field.size_gb', r => num(d(r).size_gb)],
            ['cloud.field.attached_to', r => ui().textOrDash(d(r).attached_to)]
        ],
        snapshot: [
            ['cloud.field.public', r => ui().tri(d(r).public, true)],
            ['cloud.field.encrypted', r => ui().tri(d(r).encrypted, false)]
        ],
        database: [
            ['cloud.field.engine', r => ui().textOrDash(d(r).engine)],
            ['cloud.field.public', r => ui().tri(d(r).public, true)],
            ['cloud.field.encrypted', r => ui().tri(d(r).encrypted, false)],
            ['cloud.field.authorized_networks', r => ui().list(d(r).authorized_networks)]
        ],
        bucket: [
            ['cloud.field.public', r => ui().tri(d(r).public, true)],
            ['cloud.field.encrypted', r => ui().tri(d(r).encrypted, false)]
        ],
        key: [
            ['cloud.field.owner', r => ui().textOrDash(d(r).owner)],
            ['cloud.field.is_root', r => ui().tri(d(r).is_root, true)],
            ['cloud.field.active', r => ui().tri(d(r).active)],
            ['cloud.field.age_days', r => num(d(r).age_days)],
            ['cloud.field.last_used_days', r => num(d(r).last_used_days)]
        ],
        account: [
            ['cloud.field.root_mfa', r => ui().tri(d(r).root_mfa, false)],
            ['cloud.field.root_keys', r => num(d(r).root_keys)]
        ],
        audit_log: [
            ['cloud.field.enabled', r => ui().tri(d(r).enabled, false)],
            ['cloud.field.all_regions', r => ui().tri(d(r).all_regions, false)]
        ]
    };

    function resources() {
        const list = state.data ? ui().listOf(state.data, 'resources') : [];
        return list.slice().sort((a, b) => String(a.name || a.provider_id || '').localeCompare(String(b.name || b.provider_id || '')));
    }

    function kindTab(kind) {
        const active = state.kind === kind;
        return `<button type="button" class="cloud-subtab${active ? ' cloud-subtab-active' : ''}" aria-pressed="${active ? 'true' : 'false'}"
            data-on-click="Omnia.cloud.inventory.showKind" data-args="${esc(JSON.stringify([kind]))}">${esc(t(Omnia.cloud.labels.KIND[kind]))}</button>`;
    }

    function nameCell(r) {
        const name = r.name ? `<strong>${esc(r.name)}</strong>` : '<span class="vuln-muted">—</span>';
        return `${name}<div class="vuln-muted"><code>${esc(r.provider_id)}</code></div>`;
    }

    function row(r, fields, showAccount) {
        const account = showAccount ? `<td>${esc(view().accountName(r.account_id))}</td>` : '';
        const cells = fields.map(([, cell]) => `<td>${cell(r)}</td>`).join('');
        return `<tr><td>${nameCell(r)}</td>${account}<td>${ui().textOrDash(r.region)}</td>${cells}<td>${esc(ui().when(r.last_seen))}</td></tr>`;
    }

    function tableHtml() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('cloud.inventory.load_error'))}</p>`;
        if (!state.data) return `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        const all = resources();
        if (!all.length) return `<p class="vuln-muted">${esc(t('cloud.inventory.empty'))}</p>`;
        const fields = FIELDS[state.kind] || [];
        const showAccount = !view().filter() && view().accounts().length > 1;
        const head = [
            `<th scope="col">${esc(t('cloud.col.name'))}</th>`,
            showAccount ? `<th scope="col">${esc(t('cloud.col.account'))}</th>` : '',
            `<th scope="col">${esc(t('cloud.col.region'))}</th>`,
            ...fields.map(([key]) => `<th scope="col">${esc(t(key))}</th>`),
            `<th scope="col">${esc(t('cloud.col.last_seen'))}</th>`
        ].join('');
        const shown = all.slice(state.offset, state.offset + PAGE);
        const pager = Omnia.pager ? Omnia.pager.render({ total: all.length, limit: PAGE, offset: state.offset, action: 'Omnia.cloud.inventory.page' }) : '';
        return `<div class="vuln-table-wrap"><table class="vuln-table cloud-table"><thead><tr>${head}</tr></thead>
            <tbody>${shown.map(r => row(r, fields, showAccount)).join('')}</tbody></table></div>${pager}`;
    }

    function render() {
        if (!state.body) return;
        const tabs = Object.keys(Omnia.cloud.labels.KIND).map(kindTab).join('');
        state.body.innerHTML = `
            <div class="cloud-subtabs" role="group" aria-label="${esc(t('cloud.tab.inventory'))}">${tabs}</div>
            <p class="vuln-muted">${esc(t('cloud.inventory.help'))}</p>
            <div id="cloud-inventory-table">${tableHtml()}</div>`;
    }

    function refreshTable() {
        const table = state.body && state.body.querySelector('#cloud-inventory-table');
        if (table) table.innerHTML = tableHtml();
    }

    async function load() {
        const seq = ++state.seq;
        const params = new URLSearchParams({ kind: state.kind });
        if (view().filter()) params.set('account', view().filter());
        let data = null;
        let error = false;
        try {
            const res = await Omnia.api.get(`/api/cloud/resources?${params.toString()}`, { withStatus: true });
            error = !res || !res.ok;
            data = res && res.ok ? res.data : null;
        } catch (e) {
            console.debug('Cloud resources not loaded', e);
            error = true;
        }
        // a slower answer for a kind the Admin has already left is dropped
        if (seq !== state.seq) return;
        state.data = data;
        state.error = error;
        refreshTable();
    }

    function mount(body) {
        state.body = body;
        state.data = null;
        state.error = false;
        state.offset = 0;
        render();
        return load();
    }

    function showKind(kind) {
        if (!Object.prototype.hasOwnProperty.call(Omnia.cloud.labels.KIND, kind)) return undefined;
        state.kind = kind;
        state.data = null;
        state.error = false;
        state.offset = 0;
        render();
        return load();
    }

    function page(offset) {
        const n = Number(offset);
        state.offset = Number.isSafeInteger(n) && n > 0 ? n : 0;
        refreshTable();
    }

    function openDevice() {
        if (typeof window.loadView === 'function') window.loadView('inventario-hardware', t('nav_area_inventario_hardware_title'));
    }

    function openAgent(id) {
        const n = Number(id);
        if (!Number.isSafeInteger(n) || n <= 0 || !Omnia.deepLink) return;
        Omnia.deepLink.open({ kind: 'agent', id: n });
    }

    Omnia.cloud = Omnia.cloud || {};
    Omnia.cloud.inventory = { mount, showKind, page, openDevice, openAgent, FIELDS };
})(window);

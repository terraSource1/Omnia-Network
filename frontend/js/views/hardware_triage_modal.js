// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia "New hardware" window (session 19h, part C), in the shared modal (#modal-overlay /
// #modal-content-area): one place to sort a device the scan found, or one typed by hand, into
// IT inventory / fleet, IoT, OT / PLC, Biomedical, Printer, SNMP or Exception.
//   Omnia.hardwareTriage.open({ip, mac, hostname, vendor})   a scanned device
//   Omnia.hardwareTriage.open({})                            a device typed by hand
//   Omnia.hardwareTriage.open({..., area: 'biomed'})         the area the user already chose (the
//                                                            🏥 button), selected instead of the proposal
// After an assign the window sends the window event ASSIGNED_EVENT ({mac, ip, area, id}) and keeps
// the MAC in sortedArea(), so the list that opened it can refresh (session 19h, part D).
// It shows what Omnia thinks the device is (category, vendor, confidence, evidence), pre-selects
// the proposed area and sends the choice to the sorting API. IoT also saves the category the user
// confirmed. After "Biomedical" the biomedical card opens (Omnia.biomed.card.openNew); after
// "SNMP" the SNMP view opens with its form (Omnia.snmp.openForm) and the address and name filled
// in. Paths and field names: hardware_triage_api.js. Every scan value is attacker data: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const api = () => Omnia.hardwareTriage.api;
    const blankForm = () => ({ name: '', type: '', sectorId: '', roomId: '', notes: '', mac: '', ip: '' });
    const state = {
        mode: 'scan', device: { mac: '', ip: '', hostname: '', vendor: '' }, guess: null, notice: '',
        types: [], sectors: [], rooms: [], area: '', form: blankForm(), busy: false, error: '', done: null, loading: false,
        identify: '', errorPlace: null
    };
    // a second open() while the first still loads wins: the older answers are dropped
    let openSeq = 0;
    const ASSIGNED_EVENT = 'omnia:hardware-assigned';
    // MACs sorted in this session -> area, for lists that show a stored scan; capped (RAM budget)
    const MAX_SORTED = 500;
    const sorted = new Map();

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function modal() {
        return document.getElementById('modal-content-area');
    }

    function sectorLabel(s) {
        return typeof window.locSectorName === 'function' ? window.locSectorName(s.name) : s.name;
    }

    function confidenceLevel(n) {
        return n >= 70 ? 'high' : (n >= 40 ? 'medium' : 'low');
    }

    // ---- markup -----------------------------------------------------------------------------------
    function headHtml() {
        return `<div class="hwt-head">
                <h2 class="hwt-title">${esc(t('hardware_triage.title'))}</h2>
                <button type="button" class="panel-btn" data-on-click="hideModalOverlay" aria-label="${esc(t('hardware_triage.close'))}">✕</button>
            </div>`;
    }

    function deviceHtml() {
        const f = state.form;
        if (state.mode === 'manual') {
            return `<section class="hwt-pane hwt-device" id="hwt-device">
                <p class="hwt-hint">${esc(t('hardware_triage.manual.help'))}</p>
                <div class="hwt-grid">
                    <label class="hwt-field">${esc(t('hardware_triage.field.mac'))}
                        <input type="text" class="panel-search-input" id="hwt-mac" maxlength="17" required autocomplete="off" spellcheck="false" value="${esc(f.mac)}" data-on-change="Omnia.hardwareTriage.lookupMac" data-args='["$value"]'></label>
                    <label class="hwt-field">${esc(t('hardware_triage.field.ip'))}
                        <input type="text" class="panel-search-input" id="hwt-ip" maxlength="15" autocomplete="off" spellcheck="false" value="${esc(f.ip)}"></label>
                </div>
                <div class="hwt-footer">
                    <button type="button" class="panel-btn" id="hwt-identify-btn" data-on-click="Omnia.hardwareTriage.identifyIp">${esc(t('hardware_triage.identify.button'))}</button>
                </div>
                ${state.identify ? `<p class="hwt-hint" id="hwt-identify" role="status">${esc(state.identify)}</p>` : ''}
            </section>`;
        }
        const d = state.device;
        const rows = [['hardware_triage.field.ip', d.ip], ['hardware_triage.field.mac', d.mac], ['hardware_triage.field.hostname', d.hostname], ['hardware_triage.field.vendor', d.vendor]];
        return `<section class="hwt-pane hwt-device" id="hwt-device">
                <dl class="hwt-grid">${rows.map(([key, value]) => `<div class="hwt-field"><dt>${esc(t(key))}</dt><dd class="hwt-readonly">${esc(value || '—')}</dd></div>`).join('')}</dl>
            </section>`;
    }

    function guessHtml() {
        if (state.mode === 'manual' && !state.notice) return '';
        const g = state.guess;
        const notice = state.notice ? `<div class="hwt-notice" role="alert">${esc(state.notice)}</div>` : '';
        if (!g) {
            return `<section class="hwt-pane hwt-guess" id="hwt-guess">
                <h3 class="hwt-subtitle">${esc(t('hardware_triage.guess.title'))}</h3>
                ${state.mode === 'manual' ? '' : `<p class="hwt-hint">${esc(t('hardware_triage.guess.none'))}</p>`}${notice}
            </section>`;
        }
        const level = g.confidence === null ? '' : confidenceLevel(g.confidence);
        return `<section class="hwt-pane hwt-guess" id="hwt-guess">
                <h3 class="hwt-subtitle">${esc(t('hardware_triage.guess.title'))}</h3>
                <dl class="hwt-grid">
                    <div class="hwt-field"><dt>${esc(t('hardware_triage.guess.category'))}</dt><dd>${esc(api().categoryText(g.category, state.types))}</dd></div>
                    <div class="hwt-field"><dt>${esc(t('hardware_triage.guess.vendor'))}</dt><dd>${esc(g.vendor || '—')}</dd></div>
                    <div class="hwt-field"><dt>${esc(t('hardware_triage.guess.confidence'))}</dt>
                        <dd>${level ? `<span class="hwt-confidence hwt-confidence-${esc(level)}">${esc(t('hardware_triage.guess.confidence_value', { n: Number(g.confidence) }))}</span>` : '—'}</dd></div>
                </dl>
                <h4 class="hwt-evidence-title">${esc(t('hardware_triage.guess.evidence'))}</h4>
                ${g.evidence.length
                    ? `<ul class="hwt-evidence">${g.evidence.map(line => `<li>${esc(line)}</li>`).join('')}</ul>`
                    : `<p class="hwt-hint">${esc(t('hardware_triage.guess.no_evidence'))}</p>`}
                ${g.manual ? `<p class="hwt-hint">${esc(t('hardware_triage.guess.manual'))}</p>` : ''}${notice}
            </section>`;
    }

    function areasHtml() {
        const proposed = state.guess ? state.guess.proposedArea : departmentArea();
        const info = api().AREA_INFO;
        return `<section class="hwt-pane hwt-areas" id="hwt-areas">
                <h3 class="hwt-subtitle" id="hwt-areas-title">${esc(t('hardware_triage.area.title'))}</h3>
                <div class="hwt-area-list" role="radiogroup" aria-labelledby="hwt-areas-title">
                ${api().AREAS.map(area => `<button type="button" role="radio" class="hwt-area${area === state.area ? ' is-active' : ''}" aria-checked="${area === state.area ? 'true' : 'false'}" data-area="${esc(area)}" data-on-click="Omnia.hardwareTriage.pickArea" data-args="${esc(JSON.stringify([area]))}">
                    <span class="hwt-area-icon" aria-hidden="true">${esc(info[area][0])}</span>
                    <span class="hwt-area-label">${esc(t(info[area][1]))}</span>
                    ${area === proposed ? `<span class="hwt-badge">${esc(t('hardware_triage.area.proposed'))}</span>` : ''}
                </button>`).join('')}
                </div>
            </section>`;
    }

    function placeHtml() {
        const f = state.form;
        return `<label class="hwt-field">${esc(t('hardware_triage.field.department'))}
                <select class="panel-select" id="hwt-sector" data-on-change="Omnia.hardwareTriage.pickSector" data-args='["$value"]'>
                    <option value="">${esc(t('hardware_triage.choose_department'))}</option>
                    ${state.sectors.map(s => `<option value="${esc(s.id)}"${String(s.id) === String(f.sectorId) ? ' selected' : ''}>${esc(s.icon)} ${esc(sectorLabel(s))}</option>`).join('')}
                </select></label>
            <label class="hwt-field">${esc(t('hardware_triage.field.room'))}
                <select class="panel-select" id="hwt-room">
                    <option value="">${esc(t('hardware_triage.no_room'))}</option>
                    ${state.rooms.map(r => `<option value="${esc(r.id)}"${String(r.id) === String(f.roomId) ? ' selected' : ''}>${esc(r.name)}</option>`).join('')}
                </select></label>
            ${state.sectors.length ? '' : `<p class="hwt-notice">${esc(t('hardware_triage.no_departments'))}</p>`}`;
    }

    function formHtml() {
        if (!state.area) {
            return `<section class="hwt-pane hwt-form" id="hwt-form"><p class="hwt-hint">${esc(t('hardware_triage.area.choose'))}</p></section>`;
        }
        const f = state.form;
        const types = forDepartment(api().typesFor(state.types, state.area));
        const typeTitle = state.area === 'iot' ? 'hardware_triage.field.category' : 'hardware_triage.field.type';
        return `<form class="hwt-pane hwt-form" id="hwt-form" data-on-submit="Omnia.hardwareTriage.confirm" data-prevent="1" autocomplete="off">
                <p class="hwt-hint">${esc(t(api().AREA_INFO[state.area][2]))}</p>
                <div class="hwt-grid">
                    <label class="hwt-field">${esc(t('hardware_triage.field.name'))}
                        <input type="text" class="panel-search-input" id="hwt-name" maxlength="120" required autocomplete="off" value="${esc(f.name)}"></label>
                    ${types.length ? `<label class="hwt-field">${esc(t(typeTitle))}
                        <select class="panel-select" id="hwt-type" required>
                            <option value="">${esc(t('hardware_triage.choose_type'))}</option>
                            ${types.map(entry => `<option value="${esc(entry.key)}"${entry.key === f.type ? ' selected' : ''}>${esc(api().typeLabel(entry))}</option>`).join('')}
                        </select></label>` : ''}
                    ${api().PLACE_AREAS.includes(state.area) ? placeHtml() : ''}
                    <label class="hwt-field hwt-wide">${esc(t('hardware_triage.field.notes'))}
                        <input type="text" class="panel-search-input" id="hwt-notes" maxlength="500" autocomplete="off" value="${esc(f.notes)}"></label>
                </div>
                ${errorHtml()}
                <div class="hwt-footer">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${esc(t('hardware_triage.cancel'))}</button>
                    <button type="submit" class="panel-btn primary" id="hwt-confirm"${state.busy ? ' disabled' : ''}>${esc(t('hardware_triage.confirm'))}</button>
                </div>
            </form>`;
    }

    /// The page an "already registered" refusal names, when it is the error shown and the user may open it
    function errorPlace() {
        const p = state.errorPlace;
        if (!p || !p.view || p.text !== state.error) return null;
        const access = Omnia.access;
        return access && typeof access.canOpenView === 'function' && !access.canOpenView(p.view) ? null : p;
    }

    function errorHtml() {
        if (!state.error) return '';
        const place = errorPlace();
        const link = place && typeof window.loadView === 'function'
            ? ` <button type="button" class="vuln-link" id="hwt-open-place" data-on-click="Omnia.hardwareTriage.openPlace">${esc(t('hardware_triage.error.open_area', { page: place.title }))}</button>`
            : '';
        return `<div class="hwt-error" role="alert">${esc(state.error)}${link}</div>`;
    }

    /// Closes the window and opens the page where the device already is
    function openPlace() {
        const place = errorPlace();
        if (!place || typeof window.loadView !== 'function') return;
        if (typeof window.hideModalOverlay === 'function') window.hideModalOverlay();
        window.loadView(place.view, place.title);
    }

    function doneHtml() {
        const d = state.done;
        return `<section class="hwt-pane hwt-done" id="hwt-done">
                <div class="hwt-ok" role="status">${esc(t('hardware_triage.done.assigned', { name: d.name, area: api().areaLabel(d.area) }))}</div>
                ${d.notice ? `<div class="hwt-notice" role="alert">${esc(d.notice)}</div>` : ''}
                <div class="hwt-footer">
                    <button type="button" class="panel-btn primary" data-on-click="hideModalOverlay">${esc(t('hardware_triage.close'))}</button>
                </div>
            </section>`;
    }

    /// The whole window: every pane sits inside .hwt-window.
    function html() {
        if (state.loading) return `<div class="hwt-window" id="hwt-window">${headHtml()}<div class="loader"></div></div>`;
        return `<div class="hwt-window" id="hwt-window">${headHtml()}${state.done ? doneHtml() : `${deviceHtml()}${guessHtml()}${areasHtml()}${formHtml()}`}</div>`;
    }

    function render() {
        const area = modal();
        if (area) area.innerHTML = html();
    }

    // ---- actions ----------------------------------------------------------------------------------
    function value(id) {
        const el = document.getElementById(id);
        return el ? String(el.value || '') : null;
    }

    // the inputs on screen into state.form, so a new render keeps what the user typed
    function readForm() {
        const f = state.form;
        const fields = { name: 'hwt-name', type: 'hwt-type', sectorId: 'hwt-sector', roomId: 'hwt-room', notes: 'hwt-notes', mac: 'hwt-mac', ip: 'hwt-ip' };
        Object.keys(fields).forEach(key => {
            const v = value(fields[key]);
            if (v !== null) f[key] = v;
        });
    }

    /// The kind of the chosen department ('healthcare', 'logistics', ...), '' when none is chosen.
    function facility() {
        const s = state.sectors.find(x => String(x.id) === String(state.form.sectorId));
        return s ? s.facility : '';
    }

    /// Without a classifier verdict, a department proposes an area: Biomedical in a hospital, else IT.
    function departmentArea() {
        const kind = facility();
        return kind ? (kind === 'healthcare' ? 'biomed' : 'it') : '';
    }

    /// The types of the department's kind first (same order otherwise).
    function forDepartment(types) {
        const kind = facility();
        if (!kind) return types;
        const own = entry => (entry.presets || []).includes(kind);
        return [...types.filter(own), ...types.filter(entry => !own(entry))];
    }

    /// The type to pre-select in an area: the current one if it belongs there, else the proposed one.
    function typeIn(area, current) {
        const keys = api().typesFor(state.types, area).map(entry => entry.key);
        if (keys.includes(current)) return current;
        const g = state.guess;
        return g && g.proposedArea === area && keys.includes(g.proposedType) ? g.proposedType : '';
    }

    async function open(device) {
        const area = modal();
        const overlay = document.getElementById('modal-overlay');
        if (!area || !overlay) return;
        const seq = ++openSeq;
        const given = device && typeof device === 'object' ? device : {};
        const mac = api().normalMac(given.mac);
        Object.assign(state, {
            mode: mac ? 'scan' : 'manual',
            device: { mac, ip: String(given.ip || ''), hostname: String(given.hostname || ''), vendor: String(given.vendor || '') },
            guess: null, notice: '', types: [], sectors: [], rooms: [], area: '', form: blankForm(), busy: false, error: '', done: null, loading: true,
            identify: '', errorPlace: null
        });
        render();
        overlay.style.display = 'flex';
        let found = null;
        let types = { status: 'error', types: [] };
        let sectors = [];
        try {
            [found, types, sectors] = await Promise.all([mac ? api().findNew(mac) : null, api().loadTypes(), api().loadSectors()]);
        } catch (e) {
            console.debug('New hardware: data not loaded', e);
        }
        if (seq !== openSeq) return;
        const g = found && found.item ? found.item : null;
        const d = state.device;
        Object.assign(state, {
            guess: g, types: types.status === 'ok' ? types.types : [], sectors: sectors || [], loading: false,
            notice: types.status !== 'ok' || (found && found.status !== 'ok') ? t('hardware_triage.error.load') : '',
            device: g ? { mac, ip: g.ip || d.ip, hostname: g.hostname || d.hostname, vendor: g.vendor || d.vendor } : d
        });
        state.area = api().AREAS.includes(given.area) ? given.area : (g ? g.proposedArea : '');
        state.form = Object.assign(blankForm(), {
            name: state.device.hostname || state.device.vendor || '', mac: String(given.mac || ''), ip: state.device.ip,
            type: state.area ? typeIn(state.area, '') : ''
        });
        // opened from a department or a room: both preselected (only ids the sector list knows)
        const sectorId = String(given.department_id || '');
        if (sectorId && state.sectors.some(s => String(s.id) === sectorId)) {
            state.form.sectorId = sectorId;
            state.rooms = await api().loadRooms(sectorId).catch(() => []);
            if (seq !== openSeq) return;
            const roomId = String(given.room_id || '');
            if (roomId && state.rooms.some(r => String(r.id) === roomId)) state.form.roomId = roomId;
            if (!state.area && departmentArea()) {
                state.area = departmentArea();
                state.form.type = typeIn(state.area, '');
            }
        }
        render();
    }

    // manual mode: a MAC Omnia already saw in a scan reopens the window with its proposal
    async function lookupMac(raw) {
        const mac = api().normalMac(raw);
        if (!mac || state.mode !== 'manual' || state.busy) return;
        readForm();
        const seq = openSeq;
        const found = await api().findNew(mac).catch(() => null);
        if (seq !== openSeq || !found || !found.item) return;
        await open({ mac, ip: state.form.ip, department_id: state.form.sectorId, room_id: state.form.roomId });
    }

    // manual mode: what Omnia's recognition rules know about the typed IP (no port is opened)
    async function identifyIp() {
        if (state.busy) return;
        readForm();
        const ip = state.form.ip.trim();
        if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
            state.identify = t('hardware_triage.identify.ip_required');
            return render();
        }
        const seq = openSeq;
        let res = null;
        try {
            res = await api().identifyIp(ip);
        } catch (e) {
            console.debug('New hardware: identify failed', e);
        }
        if (seq !== openSeq) return;
        readForm();
        state.identify = identifyText(res);
        render();
    }

    function identifyText(res) {
        if (!res) return t('hardware_triage.error.unreachable');
        const data = res.data && typeof res.data === 'object' ? res.data : {};
        if (!res.ok) {
            if (data.code === 'sensitive_network') return t('hardware_triage.identify.sensitive');
            return t(res.status === 403 ? 'hardware_triage.error.forbidden' : 'hardware_triage.identify.error');
        }
        if (!data.recognised) return t('hardware_triage.identify.not_recognised');
        const ui = Omnia.iot && Omnia.iot.ui;
        const label = ui ? ui.categoryText(data.category) : String(data.category || '');
        const product = [data.vendor, data.model].filter(v => typeof v === 'string' && v).join(' ');
        const n = Math.max(0, Math.min(100, Math.round(Number(data.confidence) || 0)));
        if (product && !state.form.name) state.form.name = product;
        return t('hardware_triage.identify.recognised', { label, n }) + (product ? ' · ' + product : '');
    }

    function pickArea(area) {
        if (!api().AREAS.includes(area) || state.busy || state.done) return;
        readForm();
        state.area = area;
        state.form.type = typeIn(area, state.form.type);
        state.error = '';
        render();
    }

    async function pickSector(sectorId) {
        readForm();
        state.form.sectorId = String(sectorId || '');
        state.form.roomId = '';
        state.rooms = await api().loadRooms(sectorId).catch(() => []);
        render();
    }

    // the locale key of what is missing, or '' when the choice can be sent
    function problem(mac) {
        const f = state.form;
        if (!state.area) return 'hardware_triage.error.area_required';
        if (!mac) return 'hardware_triage.error.invalid_mac';
        if (!f.name.trim()) return 'hardware_triage.error.name_required';
        if (api().typesFor(state.types, state.area).length && !f.type) return 'hardware_triage.error.type_required';
        if (state.area === 'biomed' && !(Number(f.sectorId) > 0)) return 'hardware_triage.error.department_required';
        return '';
    }

    function refuse(res) {
        state.busy = false;
        const refused = api().refusal(res && res.data, res ? res.status : 0);
        state.error = refused.text;
        state.errorPlace = refused.view ? refused : null;
        render();
    }

    async function confirm() {
        if (state.busy || state.done || state.loading) return;
        readForm();
        const mac = state.mode === 'manual' ? api().normalMac(state.form.mac) : state.device.mac;
        const missing = problem(mac);
        if (missing) {
            state.error = t(missing);
            render();
            return;
        }
        state.busy = true;
        state.error = '';
        render();
        const body = api().assignBody(Object.assign({}, state.form, { area: state.area, manual: state.mode === 'manual' }));
        try {
            const res = await api().assign(mac, body);
            if (!res.ok) return refuse(res);
            const result = api().assignResult(res.data);
            const area = state.area;
            await assigned(result, body);
            announce({ mac, ip: body.ip || state.device.ip || '', area, id: result.id });
        } catch (e) {
            console.debug('New hardware: not assigned', e);
            refuse(null);
        }
    }

    async function assigned(result, body) {
        const area = state.area;
        state.busy = false;
        state.done = { name: body.name, area, notice: '' };
        if (typeof window.showToast === 'function') {
            window.showToast(t('hardware_triage.done.assigned', { name: body.name, area: api().areaLabel(area) }), 'success');
        }
        if (area === 'biomed') {
            const card = Omnia.biomed && Omnia.biomed.card;
            if (card && typeof card.openNew === 'function' && result.id) {
                card.openNew({ hardware_id: result.id, sector_id: body.department_id || null, room_id: body.room_id || null, name: body.name });
                return;
            }
            state.done.notice = t('hardware_triage.done.biomed_card_unavailable');
        }
        if (area === 'snmp') {
            const prefill = result.prefill || { address: state.device.ip || body.ip || '', name: body.name };
            render();
            if (await openSnmpForm(prefill)) return;
            state.done.notice = t('hardware_triage.done.snmp_by_hand', { address: prefill.address });
        }
        render();
    }

    /// The list that opened the window refreshes on this event (after the biomedical card or the
    /// SNMP view opened, so a list never redraws over them).
    function announce(detail) {
        sorted.delete(detail.mac);
        sorted.set(detail.mac, detail.area);
        if (sorted.size > MAX_SORTED) sorted.delete(sorted.keys().next().value);
        if (typeof window.dispatchEvent === 'function' && typeof window.CustomEvent === 'function') {
            window.dispatchEvent(new window.CustomEvent(ASSIGNED_EVENT, { detail }));
        }
    }

    /// The area a MAC was sorted into in this session, or ''.
    function sortedArea(mac) {
        return sorted.get(api().normalMac(mac)) || '';
    }

    /// The badge a list of a stored scan shows on a row sorted in this session or, before that,
    /// into the area the stored scan row names (`sorted_area` of the server), or ''.
    function sortedBadge(mac, storedArea) {
        const area = sortedArea(mac) || storedArea || '';
        return area ? `<span class="hwt-sorted-badge">✅ ${esc(t('hardware_triage.list.sorted', { area: api().areaLabel(area) }))}</span>` : '';
    }

    /// The SNMP view with its "add device" form, the address and name typed in; the credentials
    /// are typed there by the user. False when the form could not be opened here.
    async function openSnmpForm(prefill) {
        const snmp = Omnia.snmp;
        if (!snmp || typeof snmp.openForm !== 'function' || typeof window.loadView !== 'function') return false;
        await window.loadView('snmp', t('snmp.title'));
        snmp.openForm(null);
        const ip = document.getElementById('snmp-form-ip');
        const name = document.getElementById('snmp-form-name');
        if (!ip || !name) return false;
        ip.value = prefill.address;
        name.value = prefill.name;
        if (typeof window.hideModalOverlay === 'function') window.hideModalOverlay();
        return true;
    }

    Object.assign(Omnia.hardwareTriage, {
        open, pickArea, pickSector, lookupMac, identifyIp, confirm, openPlace, sortedArea, sortedBadge, ASSIGNED_EVENT,
        // for the tests
        html, state, problem
    });
})(window);

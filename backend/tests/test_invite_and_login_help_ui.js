// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4j (J2): the login page only signs in and explains what to do without an account or with a
// forgotten password; colleagues are invited instead of getting a password from the administrator.
// - login.html stays frozen; js/login_page.js adds "No account? Ask the administrator" and the
//   "Forgot your password?" explanation (user → administrator, administrator → emergency key);
//   no registration anywhere; the texts exist in the five languages, the old mixed DE/EN one is gone;
// - invite.html + js/invite_page.js: masked text fields only (never password inputs), the token taken
//   off the address, the three public routes, every refusal translated;
// - Users & Roles: "Invite a colleague" (primary) next to "Create with a password", the pending list
//   with Renew / Revoke, kit button classes, no browser dialogs, server values escaped.
//
//   node backend/tests/test_invite_and_login_help_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];
const LOCALES = Object.fromEntries(LANGS.map(lang => {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return [lang, host.omniaLocales[lang]];
}));
const hasKey = key => LANGS.every(lang => typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key].length > 0);

// ------------------------------------------------------------------ texts
const literalKeys = src => [...src.matchAll(/'((?:login_i18n|invite_page|user_invites|role\.name|auth_hardening)\.[a-z0-9_.]+)'/g)].map(m => m[1]);
for (const file of ['frontend/js/login_page.js', 'frontend/js/invite_page.js', 'frontend/js/views/settings_user_invites.js', 'frontend/js/views/settings_sections.js']) {
    for (const key of literalKeys(read(file))) assert(hasKey(key), `${file}: ${key} missing in a language`);
}
for (const lang of LANGS) {
    const forgot = LOCALES[lang]['login_i18n.forgot_password'];
    assert(!/[/]|Disaster|Recovery|Notfall|emergen|urgence|Ripristino/i.test(forgot), `${lang}: forgot_password is a plain question: ${forgot}`);
}
assert.strictEqual(LOCALES.de['login_i18n.forgot_password'], 'Passwort vergessen?');
assert.strictEqual(LOCALES.it['login_i18n.no_account'], "Non hai un account? Chiedi all'amministratore di Omnia.");
assert.strictEqual(LOCALES.it['user_invites.invite_button'], 'Invita un collega');

// ------------------------------------------------------------------ login page
const loginHtml = read('frontend/login.html');
assert(loginHtml.includes('data-on-click="openRecoveryOrAlert"'), 'login.html stays frozen with its link');
const loginJs = read('frontend/js/login_page.js');
for (const src of [loginHtml, loginJs, read('frontend/js/login_i18n.js')]) {
    assert(!/\/api\/(register|signup|users)\b|['"][a-z_.]*(register|sign_up|signup)[a-z_.]*['"]/i.test(src), 'the login page offers no registration');
}

class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.attrs = {};
        this.listeners = {};
        this.textContent = '';
        this.hidden = false;
        this.className = '';
        this.parent = null;
    }
    set innerHTML(v) { throw new Error('login_page.js builds its help as nodes, never innerHTML'); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
    appendChild(kid) { kid.parent = this; this.children.push(kid); return kid; }
    append(...kids) { kids.forEach(k => this.appendChild(k)); }
    insertAdjacentElement(where, el) {
        const kids = this.parent.children;
        el.parent = this.parent;
        kids.splice(kids.indexOf(this) + 1, 0, el);
    }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    querySelector(sel) { return this.all().find(e => sel === '.options-row' && e.className === 'options-row') || null; }
    all() { return [this, ...this.children.flatMap(c => c.all())]; }
}

function loadLogin() {
    const form = new El('form');
    form.id = 'login-form';
    const options = form.appendChild(new El('div'));
    options.className = 'options-row';
    const link = options.appendChild(new El('a'));
    link.setAttribute('data-on-click', 'openRecoveryOrAlert');
    const body = new El('body');
    body.appendChild(form);
    const document = {
        createElement: tag => new El(tag),
        getElementById: id => body.all().find(e => e.id === id) || null,
        querySelector: sel => body.all().find(e => sel.includes('openRecoveryOrAlert') && e.getAttribute('data-on-click') === 'openRecoveryOrAlert') || null,
        addEventListener() {},
    };
    let rescued = 0;
    const win = {
        OmniaLoginI18n: { t: key => LOCALES.it[key] || key },
        openDisasterRecoveryModal: () => { rescued += 1; },
        addEventListener() {},
        location: { search: '' },
    };
    const run = new Function('window', 'document', 'localStorage', 'fetch', `${loginJs}\nreturn { openRecoveryOrAlert };`);
    const api = run(win, document, {}, () => Promise.reject(new Error('offline')));
    return { api, form, link, rescued: () => rescued };
}

{
    const { api, form, link, rescued } = loadLogin();
    const nodes = form.all();
    const noAccount = nodes.find(e => e.getAttribute('data-i18n') === 'login_i18n.no_account');
    assert(noAccount && noAccount.textContent.includes('amministratore'), 'the "no account" line is under the form');
    const help = nodes.find(e => e.id === 'login-account-help');
    assert(help && help.hidden, 'the forgotten-password help starts closed');
    assert.strictEqual(form.children[1], help, 'the help opens right under the link row');
    assert.strictEqual(api.openRecoveryOrAlert(), false, 'the link does not change the address');
    assert(!help.hidden && link.attrs['aria-expanded'] === 'true');
    const keys = help.all().map(e => e.getAttribute('data-i18n')).filter(Boolean);
    for (const key of ['login_i18n.help.user_text', 'login_i18n.help.admin_text', 'login_i18n.help.use_rescue_key']) assert(keys.includes(key), key);
    const rescue = help.all().find(e => e.getAttribute('data-i18n') === 'login_i18n.help.use_rescue_key');
    assert(rescue.className.split(' ').includes('btn') && rescue.type === 'button');
    rescue.listeners.click();
    assert.strictEqual(rescued(), 1, 'only the emergency-key button opens the recovery');
    api.openRecoveryOrAlert();
    assert(help.hidden, 'the link closes it again');
}

// ------------------------------------------------------------------ invite page
const inviteHtml = read('frontend/invite.html');
const inviteJs = read('frontend/js/invite_page.js');
for (const src of [inviteHtml, inviteJs]) {
    assert(!/type\s*=\s*["']?password/i.test(src), 'no password inputs on the invite page');
    assert(!/\balert\(|\bconfirm\(|\bprompt\(/.test(src), 'no browser dialogs');
}
assert(!/<script>|\son[a-z]+=/i.test(inviteHtml), 'no inline scripts or handlers (CSP)');
assert(/js\/login_i18n\.js/.test(inviteHtml) && /js\/invite_page\.js/.test(inviteHtml));
assert((inviteJs.match(/class="omnia-secret" id=/g) || []).length === 1 && /autocomplete="off" spellcheck="false"/.test(inviteJs), 'secret fields are masked text inputs');
for (const route of ['/api/invite/check', '/api/invite/two-factor', '/api/invite/accept']) assert(inviteJs.includes(`'${route}'`), route);
assert(/history\.replaceState\(null, '', window\.location\.pathname\)/.test(inviteJs), 'the token leaves the address bar');
for (const id of ['invite_used', 'invite_expired', 'invite_revoked', 'invite_invalid', 'invalid_code', 'no_pending_setup', 'user_exists']) {
    assert(new RegExp(`${id}: 'invite_page\\.error\\.`).test(inviteJs), `refusal ${id} is translated`);
}
for (const id of ['invite_replaced']) assert(new RegExp(`${id}: 'invite_page\\.error\\.`).test(inviteJs), `refusal ${id} is translated`);
// V3-4: the recovery codes can be copied and downloaded, and the way on waits for "I saved them"
assert(/id="invite-codes-copy"/.test(inviteJs) && /id="invite-codes-download"/.test(inviteJs), 'copy and download the recovery codes');
assert(/id="invite-codes-saved"/.test(inviteJs) && /id="invite-to-login"\$\{state\.saved \? '' : ' disabled'\}/.test(inviteJs), 'the login button waits for the saved box');
// V3-13: the key in groups of four, as in the first-run setup
assert(/esc\(grouped\(setup\.secret\)\)/.test(inviteJs));
// V3-3: the wrong-code text starts from the code, not from the phone clock
for (const lang of Object.keys(LOCALES)) {
    const text = LOCALES[lang]['invite_page.error.invalid_code'];
    assert(text.includes('6') && text.indexOf('30') > 0, `${lang}: the code first`);
}

// V3-3: a reload (no fragment) goes on with the link this tab kept; a refused link is forgotten
(async () => {
    const store = { omnia_invite_token: 'kept-token-123' };
    const sent = [];
    const root = { innerHTML: '' };
    const listeners = {};
    const win = {
        location: { hash: '', pathname: '/invite.html', reload() {} },
        history: { replaceState() { throw new Error('no fragment: nothing to strip'); } },
        sessionStorage: {
            getItem: k => (k in store ? store[k] : null),
            setItem: (k, v) => { store[k] = String(v); },
            removeItem: k => { delete store[k]; }
        },
        addEventListener: (name, fn) => { listeners[name] = fn; },
        btoa: x => Buffer.from(x).toString('base64'),
        OmniaLoginI18n: { ready: Promise.resolve(), t: (key, p) => (LOCALES.en[key] || key).replace(/\{(\w+)\}/g, (m, n) => (p && n in p ? p[n] : m)) }
    };
    const doc = {
        getElementById: id => (id === 'invite-root' ? root : null),
        createElement: () => ({}),
        body: { appendChild() {} },
        addEventListener() {}
    };
    const fetch = async (url, options) => {
        sent.push({ url, body: JSON.parse(options.body) });
        return { status: 410, ok: false, json: async () => ({ detail: 'invite_replaced' }) };
    };
    new Function('window', 'document', 'fetch', inviteJs)(win, doc, fetch);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepStrictEqual(sent.map(r => [r.url, r.body.token]), [['/api/invite/check', 'kept-token-123']], 'the kept link is checked again');
    assert(!('omnia_invite_token' in store), 'a replaced link is forgotten by the tab');
    assert(root.innerHTML.includes('replaced by a new one'), root.innerHTML);
    assert(typeof listeners.hashchange === 'function', 'another link pasted in the tab starts again');
})().catch(e => { console.error(e); process.exit(1); });

// ------------------------------------------------------------------ Users & Roles
const sections = read('frontend/js/views/settings_sections.js');
assert(/class="btn btn-primary" data-on-click="Omnia\.settings\.invites\.open"/.test(sections), '"Invite a colleague" is the primary action');
assert(/class="btn" data-on-click="openUserModal"/.test(sections), 'creating with a password stays, as a secondary button');
const invitesJs = read('frontend/js/views/settings_user_invites.js');
assert(!/\balert\(|\bconfirm\(|\bprompt\(/.test(invitesJs), 'no browser dialogs');
assert(/window\.showConfirmDialog\(/.test(invitesJs), 'revoking asks with the app dialog');
assert(/Omnia\.reauth\.withPassword/.test(invitesJs), 'an Administrator invite asks for the caller\'s own password');
for (const button of invitesJs.match(/<button[^>]*>/g)) {
    assert(/class="btn( btn-(primary|danger|ghost|sm|icon))*"/.test(button), `kit classes only: ${button}`);
    assert(!/style=/.test(button), `no inline style on buttons: ${button}`);
}
// whoever opens the link first gets the account: the link window says to hand it over privately
assert(/user-invite-warning[^`]*t\('user_invites\.private_warning', \{ username: created\.username \}\)/.test(invitesJs), 'the private-link warning is shown with the link');
for (const lang of Object.keys(LOCALES)) assert(LOCALES[lang]['user_invites.private_warning'].includes('{username}'), lang);
// ASCII names only, as the server takes them
assert(invitesJs.includes('const USERNAME = /^[A-Za-z0-9._@-]{1,64}$/;'));
// V3-15: renewing asks first and says "renewed"; V3-5: no site, no "one site only"; V3-16: private wording
assert(/async function renew\(id, username\) \{\s*const confirmed = await window\.showConfirmDialog/.test(invitesJs), 'renewing asks first');
assert(invitesJs.includes("showLink(res.data, true)") && invitesJs.includes("'user_invites.renewed_title'"));
assert(invitesJs.includes("${sites.length ? '' : ' disabled'}") && invitesJs.includes("t('user_invites.scope_local_none')"));
assert(invitesJs.includes("'user_invites.invite_button_private'") && invitesJs.includes("'user_invites.modal_intro_private'"));
for (const lang of Object.keys(LOCALES)) {
    for (const role of ['administrator', 'worker', 'viewer']) assert(!/\(/.test(LOCALES[lang]['role.name.' + role]), `${lang} role.name.${role} in one language`);
}
const appJs = read('frontend/app.js');
assert(appJs.indexOf("'js/views/settings_user_invites.js'") > appJs.indexOf("'js/views/settings_modals.js'"), 'app.js loads the invites module');
assert(read('frontend/index.html').includes('css/user_invites.css'));

{
    const tbody = { innerHTML: '', attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
    const escapeHTML = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    const Omnia = {
        settings: { roleName: r => r },
        api: { get: async () => ({ ok: true, status: 200, data: { items: [
            { id: 3, username: '<img src=x onerror=alert(1)>', role: 'Worker', expires_at: Date.now() / 1000 + 7200 },
            { id: 2, username: 'giulia', role: 'Worker', expires_at: Date.now() / 1000 + 3600, used_at: Date.now() / 1000 - 60, used_ip: '10.0.0.<b>7</b>' }
        ] } }) },
    };
    const win = { escapeHTML };
    const doc = { getElementById: id => (id === 'user-invites-tbody' ? tbody : null) };
    new Function('window', 'document', 'Omnia', 't', invitesJs)(win, doc, Omnia, (key, p) => (LOCALES.en[key] || key).replace(/\{(\w+)\}/g, (m, n) => (p && n in p ? p[n] : m)));
    assert(Omnia.settings.invites.renderCard().includes('id="user-invites-tbody" data-loaded="0"'));
    Omnia.settings.invites.load().then(() => {
        assert(!tbody.innerHTML.includes('<img'), 'a server value never becomes markup');
        assert(tbody.innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;'));
        assert(tbody.innerHTML.includes('in 1 hours') || tbody.innerHTML.includes('in 2 hours'), tbody.innerHTML);
        assert(tbody.innerHTML.includes('data-on-click="Omnia.settings.invites.revoke"'));
        // a used invite: when and from where, escaped, and no Renew / Revoke on its row
        const used = tbody.innerHTML.split('<tr').find(row => row.includes('giulia'));
        assert(used.includes('Used on ') && used.includes('from 10.0.0.&lt;b&gt;7&lt;/b&gt;'), used);
        assert(!used.includes('data-on-click'), 'nothing to renew or revoke on a used invite');
        assert.strictEqual(tbody.attrs['data-loaded'], '1');
        console.log('OK: login help, invite page and Users & Roles invitations');
    }).catch(e => { console.error(e); process.exit(1); });
}

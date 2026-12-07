// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20g: the eye button of the secret fields (frontend/js/components/secret_reveal.js) on a tiny
// fake DOM. Checks: fields already on the page and fields rendered later get one button
// (type="button", aria-pressed, aria-label in words, aria-controls); a click reveals and masks by a
// class only (type stays "text", autocomplete stays "off"); the field is masked again when focus leaves
// field and button, 30 s after the last reveal or keystroke, on submit, when the page is hidden and
// when the view changes; something inserted right after the field leaves the wrapper; the login
// shield swaps the field, drops the old eye, loads the module and its toggle never changes the type;
// app.js loads the module and the labels exist in five languages.
//
//   node backend/tests/test_secret_reveal_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SOURCE = read('frontend/js/components/secret_reveal.js');

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;

// ---- a tiny DOM ----
function makeDom() {
    const records = [];
    const listeners = {};
    const doc = {};

    class Node {
        constructor(tag) {
            this.tagName = tag.toUpperCase();
            this.attrs = {};
            this.dataset = {};
            this.children = [];
            this.parentNode = null;
            this.offsetWidth = 0;
            const classes = new Set();
            const self = this;
            this.classList = {
                add: (...n) => n.forEach(c => classes.add(c)),
                remove: (...n) => n.forEach(c => classes.delete(c)),
                contains: c => classes.has(c),
                toggle: c => (classes.has(c) ? (classes.delete(c), false) : (classes.add(c), true)),
            };
            Object.defineProperty(this, 'className', {
                get: () => [...classes].join(' '),
                set: v => { classes.clear(); String(v).split(/\s+/).filter(Boolean).forEach(c => classes.add(c)); },
            });
            Object.defineProperty(this, 'innerHTML', { set() { throw new Error(`${self.tagName}: no HTML strings`); } });
        }
        get attributes() { return Object.keys(this.attrs).map(name => ({ name, value: this.attrs[name] })); }
        setAttribute(name, value) { this.attrs[name] = String(value); if (name === 'id') this.id = String(value); }
        getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; }
        get nextSibling() {
            if (!this.parentNode) return null;
            const list = this.parentNode.children;
            return list[list.indexOf(this) + 1] || null;
        }
        detach() {
            if (!this.parentNode) return;
            const list = this.parentNode.children;
            list.splice(list.indexOf(this), 1);
            this.parentNode = null;
        }
        insertBefore(node, ref) {
            node.detach();
            const i = ref ? this.children.indexOf(ref) : this.children.length;
            this.children.splice(i < 0 ? this.children.length : i, 0, node);
            node.parentNode = this;
            records.push({ target: this, addedNodes: [node] });
            return node;
        }
        appendChild(node) { return this.insertBefore(node, null); }
        replaceChildren(...nodes) {
            this.children.slice().forEach(c => c.detach());
            nodes.forEach(n => { n.detach(); this.children.push(n); n.parentNode = this; });
            records.push({ target: this, addedNodes: nodes });
        }
        replaceWith(node) { const parent = this.parentNode; parent.insertBefore(node, this); this.detach(); }
        remove() { this.detach(); }
        contains(node) { for (let n = node; n; n = n.parentNode) if (n === this) return true; return false; }
        closest(sel) { for (let n = this; n && n.classList; n = n.parentNode) if (matches(n, sel)) return n; return null; }
        descendants() { return this.children.flatMap(c => [c, ...c.descendants()]); }
        querySelectorAll(sel) { return this.descendants().filter(n => matches(n, sel)); }
        querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
        getElementsByClassName(name) {
            const root = this;
            return { [Symbol.iterator]: () => root.querySelectorAll('.' + name)[Symbol.iterator]() };
        }
        focus() { doc.activeElement = this; }
    }
    function matches(node, sel) {
        if (sel.startsWith('.')) return node.classList.contains(sel.slice(1));
        const attr = sel.match(/^\[([\w-]+)="([^"]*)"\]$/);
        if (attr) return node.getAttribute(attr[1]) === attr[2];
        return node.tagName === sel.toUpperCase();
    }

    const html = new Node('html');
    const body = new Node('body');
    html.appendChild(body);
    Object.assign(doc, {
        documentElement: html,
        body,
        activeElement: body,
        visibilityState: 'visible',
        createElement: tag => new Node(tag),
        createElementNS: (ns, tag) => new Node(tag),
        getElementById: id => html.descendants().find(n => n.id === id) || null,
        querySelector: sel => html.querySelector(sel),
        querySelectorAll: sel => html.querySelectorAll(sel),
        getElementsByClassName: name => html.getElementsByClassName(name),
        addEventListener: (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); },
        dispatchEvent: () => true,
    });
    const fire = (type, props) => {
        let prevented = false;
        const event = Object.assign({ type, preventDefault: () => { prevented = true; } }, props);
        (listeners[type] || []).forEach(fn => fn(event));
        return prevented;
    };

    let observerCallback = null;
    class MutationObserver {
        constructor(cb) { observerCallback = cb; }
        observe() {}
    }
    // deliver pending DOM changes until the observer's own changes settle (as microtasks would)
    const flush = () => {
        for (let round = 0; records.length && round < 10; round += 1) observerCallback(records.splice(0));
    };

    let now = 0;
    let nextId = 1;
    const timers = new Map();
    const setTimeout = (fn, ms) => { timers.set(nextId, { fn, at: now + ms }); return nextId++; };
    const clearTimeout = id => timers.delete(id);
    const advance = ms => {
        now += ms;
        for (const [id, timer] of [...timers]) if (timer.at <= now) { timers.delete(id); timer.fn(); }
    };

    const input = (attrs, tag = 'input') => {
        const el = new Node(tag);
        Object.keys(attrs).forEach(name => el.setAttribute(name, attrs[name]));
        if (tag === 'input') el.type = attrs.type || 'text';
        el.className = attrs.class || '';
        return el;
    };
    return { doc, body, fire, flush, advance, input, MutationObserver, setTimeout, clearTimeout, Node };
}

function loadModule(dom, extraWindow) {
    const window = extraWindow;
    if (!window.t) window.t = key => (key in EN ? EN[key] : key);
    new Function('window', 'document', 'MutationObserver', 'setTimeout', 'clearTimeout', SOURCE)(
        window, dom.doc, dom.MutationObserver, dom.setTimeout, dom.clearTimeout);
    return window;
}

const secretAttrs = id => ({ type: 'text', class: 'omnia-secret', autocomplete: 'off', spellcheck: 'false', id });
const buttonOf = field => field.parentNode.querySelector('.omnia-secret-toggle');
const revealed = field => field.classList.contains('omnia-secret-revealed');

// ---- fields on the page before the module, and fields rendered later ----
const dom = makeDom();
const form = dom.doc.createElement('form');
dom.body.appendChild(form);
const staticField = dom.input(secretAttrs('bot-token'));
form.appendChild(staticField);
const plain = dom.input({ type: 'text', id: 'username' });
form.appendChild(plain);
const view = dom.doc.createElement('div');
view.className = 'content-view';
dom.body.appendChild(view);
const win = loadModule(dom, { Omnia: {} });
dom.flush();

assert.ok(win.Omnia && win.Omnia.secretReveal, 'Omnia.secretReveal is published');
assert.ok(staticField.parentNode.classList.contains('omnia-secret-wrap'), 'a field already on the page is wrapped');
assert.strictEqual(staticField.parentNode.parentNode, form, 'the wrapper takes the field\'s place');
let button = buttonOf(staticField);
assert.ok(button, 'a field already on the page gets the eye button');
assert.strictEqual(button.type, 'button', 'the button never submits the form');
assert.strictEqual(button.getAttribute('aria-pressed'), 'false');
assert.strictEqual(button.getAttribute('aria-label'), EN['secret_reveal.show']);
assert.strictEqual(button.getAttribute('aria-controls'), 'bot-token');
assert.strictEqual(plain.parentNode, form, 'ordinary text fields are left alone');

const later = dom.input(secretAttrs('later'));
view.appendChild(later);
dom.flush();
assert.ok(buttonOf(later), 'a field rendered later gets the eye button');
dom.flush();
assert.strictEqual(later.parentNode.querySelectorAll('.omnia-secret-toggle').length, 1, 'one button per field');

const area = dom.input({ class: 'omnia-secret cloud-secret-area', id: 'key' }, 'textarea');
view.appendChild(area);
dom.flush();
assert.ok(area.parentNode.classList.contains('omnia-secret-wrap-area'), 'a secret textarea gets the top-corner button');

// ---- the wrapper keeps the field's place in flex rows, flex columns and block containers ----
win.getComputedStyle = el => el.computed || {};
const placed = (parentStyle, fieldStyle, widths) => {
    const parent = dom.doc.createElement('div');
    parent.computed = parentStyle;
    view.appendChild(parent);
    const field = dom.input(secretAttrs(''));
    field.computed = fieldStyle;
    Object.assign(field, widths || {});
    parent.appendChild(field);
    dom.flush();
    return field.parentNode;
};
assert.ok(placed({ display: 'flex', flexDirection: 'row' }, { flexGrow: '1' }).classList.contains('omnia-secret-wrap-grow'),
    'a growing field in a flex row: the wrapper grows');
assert.ok(placed({ display: 'flex', flexDirection: 'column' }, {}).classList.contains('omnia-secret-wrap-fill'),
    'a field in a flex column: the field fills the wrapper');
const narrow = placed({ display: 'block' }, {}, { offsetWidth: 0 });
assert.ok(!narrow.classList.contains('omnia-secret-wrap-inline') && !narrow.dataset.fit, 'a hidden field is measured later');
narrow.clientWidth = 400;
narrow.children[0].offsetWidth = 180;
dom.fire('focusin', { target: narrow.children[0] });
assert.ok(narrow.classList.contains('omnia-secret-wrap-inline'), 'a field narrower than its container: the wrapper shrinks to it');
delete win.getComputedStyle;

// ---- click: a class, never the type ----
assert.strictEqual(dom.fire('mousedown', { target: button }), true, 'pressing the button keeps the focus in the field');
dom.fire('click', { target: button });
assert.ok(revealed(staticField), 'the click reveals what was typed');
assert.strictEqual(button.getAttribute('aria-pressed'), 'true');
assert.strictEqual(button.getAttribute('aria-label'), EN['secret_reveal.hide']);
assert.strictEqual(staticField.type, 'text', 'the type never changes');
assert.strictEqual(staticField.getAttribute('autocomplete'), 'off', 'autocomplete stays off');
assert.ok(staticField.classList.contains('omnia-secret'), 'the field stays an omnia-secret field');
dom.fire('click', { target: button });
assert.ok(!revealed(staticField), 'a second click masks it again');
assert.strictEqual(button.getAttribute('aria-pressed'), 'false');

// ---- focus leaving the field and its button ----
dom.fire('click', { target: button });
dom.fire('focusout', { target: staticField, relatedTarget: button });
assert.ok(revealed(staticField), 'moving from the field to its button keeps it revealed');
dom.fire('focusout', { target: button, relatedTarget: staticField });
assert.ok(revealed(staticField), 'moving back to the field keeps it revealed');
dom.fire('focusout', { target: staticField, relatedTarget: plain });
assert.ok(!revealed(staticField), 'leaving the field masks it');
assert.strictEqual(button.getAttribute('aria-pressed'), 'false');
dom.fire('click', { target: button });
dom.fire('focusout', { target: button, relatedTarget: null });
assert.ok(!revealed(staticField), 'leaving the button for nothing masks it');

// ---- 30 s timer, restarted by typing ----
dom.fire('click', { target: button });
dom.advance(29000);
assert.ok(revealed(staticField));
dom.fire('input', { target: staticField });
dom.advance(29000);
assert.ok(revealed(staticField), 'typing restarts the 30 s');
dom.advance(1500);
assert.ok(!revealed(staticField), 'masked 30 s after the last keystroke');

// ---- submit, hidden page, new view ----
dom.fire('click', { target: button });
dom.fire('submit', { target: form });
assert.ok(!revealed(staticField), 'submitting the form masks its fields');

dom.fire('click', { target: button });
dom.doc.visibilityState = 'hidden';
dom.fire('visibilitychange', {});
assert.ok(!revealed(staticField), 'a hidden page masks every field');
dom.doc.visibilityState = 'visible';

dom.fire('click', { target: buttonOf(later) });
dom.fire('click', { target: button });
view.replaceChildren(dom.doc.createElement('div'));
dom.flush();
assert.ok(!revealed(staticField), 'a new view masks the fields left on the page (modals, top bar)');
assert.ok(!dom.doc.documentElement.contains(later), 'the old view\'s fields are gone with it');

// ---- something put right after the field (password_policy.js meter) leaves the wrapper ----
const meter = dom.doc.createElement('ul');
meter.className = 'password-policy-meter';
const wrap = staticField.parentNode;
wrap.insertBefore(meter, staticField.nextSibling);
dom.flush();
assert.strictEqual(meter.parentNode, form, 'the meter goes after the wrapper');
assert.strictEqual(wrap.nextSibling, meter);
assert.deepStrictEqual(wrap.children.map(c => c.className), ['omnia-secret', 'omnia-secret-toggle']);

// ---- the login page: the shield swaps the field, the module adds the button ----
const login = makeDom();
const group = login.doc.createElement('div');
group.className = 'input-group';
login.body.appendChild(group);
const original = login.input({ type: 'password', id: 'password', name: 'omnia_user_secret', autocomplete: 'new-password' });
group.appendChild(original);
const eye = login.doc.createElement('span');
eye.setAttribute('data-testid', 'toggle-password');
group.appendChild(eye);
const loginWindow = {
    OmniaLoginI18n: { t: key => (key in LOCALES.it ? LOCALES.it[key] : key) },
    OmniaSetupRecovery: {},
};
global.window = loginWindow;
global.document = login.doc;
new Function(read('frontend/js/login_password_shield.js'))();
const field = login.doc.getElementById('password');
assert.notStrictEqual(field, original, 'the password input is replaced');
assert.strictEqual(field.type, 'text');
assert.ok(field.classList.contains('omnia-secret'));
assert.strictEqual(eye.parentNode, null, 'the old eye of login.html is gone');
const script = login.body.children.find(n => n.tagName === 'SCRIPT');
assert.ok(script && /^js\/components\/secret_reveal\.js(\?|$)/.test(script.src), 'the shield loads the module');
const loginModule = loadModule(login, loginWindow);
login.flush();
const loginButton = buttonOf(field);
assert.ok(loginButton, 'the login field gets the eye button');
assert.strictEqual(loginButton.getAttribute('aria-label'), LOCALES.it['secret_reveal.show'], 'login page texts come from OmniaLoginI18n');
loginWindow.togglePassword();
assert.ok(revealed(field) && field.type === 'text', 'the old toggle reveals through the class, never the type');
assert.strictEqual(loginModule, loginWindow);
assert.ok(loginWindow.OmniaSetupRecovery.secretReveal && !('Omnia' in loginWindow), 'no new window global on the login page');
delete global.window;
delete global.document;

// ---- sources: no type change, loaded everywhere, five languages ----
assert.ok(!/password/.test(SOURCE.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, '')), 'the module never mentions a password type');
assert.strictEqual((SOURCE.match(/\.type\s*=(?!=)/g) || []).length, 1, 'the only type the module sets is the button\'s');
assert.ok(!/setAttribute\(\s*['"]type/.test(SOURCE), 'no type attribute either');
assert.ok(/button\.type = 'button'/.test(SOURCE));
assert.ok(!/autocomplete/.test(SOURCE.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, '')), 'the module never touches autocomplete');
assert.ok(read('frontend/app.js').includes("'js/components/secret_reveal.js'"), 'app.js loads the module');
assert.ok(/\.omnia-secret\.omnia-secret-revealed\s*{[^}]*-webkit-text-security:\s*none/.test(read('frontend/style.css')),
    'style.css unmasks revealed fields');
for (const [lang, dict] of Object.entries(LOCALES)) {
    for (const key of ['secret_reveal.show', 'secret_reveal.hide']) {
        assert.ok(typeof dict[key] === 'string' && dict[key].trim(), `${lang}: ${key}`);
    }
}

console.log('OK: secret fields get a show/hide button (class only, re-masked on blur, timeout, submit, hidden page, new view)');

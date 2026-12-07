// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20d: "Connect a PC or server" (frontend/js/views/endpoint_connect.js) driven with
// /api/endpoint/ mocked. Checks: the exact one-line commands (PowerShell and curl | sudo sh) and the
// manual fallback with the SHA-256; anything unexpected in the code or the address never reaches a
// command; Admin only; buttons only for platforms whose package is on the server and while the
// agents are on; the plain-HTTP warning; the wait turns into "Connected" with the device's name
// (escaped) when a new agent of that OS appears, and stops polling; an expired code goes back to
// the choice. Over HTTPS (private CA behind Caddy): the commands check the CA fingerprint before
// anything runs and trust only that CA; without a CA root on the server no command is offered.
// Session 4c: wget where curl is missing (minimal Debian); over plain HTTP a page opened with a
// `.local` (or single-label) name puts Omnia's LAN IP from the code answer in the commands.
//
//   node backend/tests/test_endpoint_connect_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
const E = (key, params) => escapeHTML(t(key, params));
console.debug = () => {};

const EVIL = '"><img src=x onerror=alert(1)>';
const SHA = 'ab'.repeat(32);
const CODE = 'ABCDEF-GHIJKL-MNOPQR-STUVWX';

// ---- browser stand-ins
let admin = true;
let protocol = 'http:';
let pageHost = '192.168.1.10';
let serverIp = null;
const timers = [];
const toasts = [];
const calls = [];
let agentsReply = [];
let packagesReply = [];
let caReply = { available: false, file: 'omnia-ca.pem', sha256: null };
const CA_SHA = 'cd'.repeat(32);
let loads = 0;
const win = {
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type]),
    setInterval: fn => { timers.push(fn); return timers.length; },
    clearInterval: id => { timers[id - 1] = null; },
    get location() { return { origin: protocol === 'https:' ? `https://${pageHost}` : `${protocol}//${pageHost}:8000`, protocol }; }
};
global.document = { body: { contains: () => true }, getElementById: () => null };
global.Omnia = {
    endpoint: { agents: { load: async () => { loads += 1; } } },
    api: {
        get: async (url, opts) => {
            calls.push(['GET', url, opts]);
            const data = url.endsWith('install-packages') ? { packages: packagesReply, ca: caReply } : { agents: agentsReply, settings: { active: true } };
            return opts && opts.withStatus ? { ok: true, status: 200, data } : data;
        },
        post: async (url, body) => {
            calls.push(['POST', url, body]);
            return { status: 'success', code: CODE, os: body.os, expires_at: Date.now() / 1000 + 3600, server_ip: serverIp };
        }
    }
};
new Function('window', read('frontend/js/views/endpoint_connect.js'))(win);
const connect = Omnia.endpoint.connect;
const flush = () => new Promise(resolve => setImmediate(resolve));

// Linux: as root directly, else through sudo; curl, else wget; stops with a message when both
// downloaders or sudo are missing (collaudo 2026-11-17, D1: Debian installed with a root password
// has no sudo; 2026-11-18: a minimal Debian has wget but no curl)
const AS_ROOT = `s=; [ "$(id -u)" = 0 ] || s=sudo; `;
const LINUX_CHECKS = AS_ROOT +
    `t=; if command -v curl >/dev/null 2>&1; then t=curl; elif command -v wget >/dev/null 2>&1; then t=wget; fi; ` +
    `if [ -z "$t" ]; then echo 'Omnia agent NOT installed: curl and wget are missing. Install curl (apt install -y curl, dnf install -y curl or apk add curl) and run this command again' >&2; ` +
    `elif [ -n "$s" ] && ! command -v sudo >/dev/null 2>&1; then echo 'Omnia agent NOT installed: sudo is missing. Run this command as root (su -)' >&2; else `;
const WGET_FAILED = `echo 'Omnia agent NOT installed: the download from Omnia failed (is it reachable from here?)' >&2`;

/** Runs a Linux one-line command in sh with fake id/curl/wget/sudo/sha256sum first in PATH: the
 *  script "downloaded" only prints what it was given (wget also how it was called); returns what
 *  the command printed. */
function runLinuxCommand(one, { uid, curl = true, wget = false, wgetFails = false, sudo = true }) {
    const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
    const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'omnia-connect-'));
    const tool = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    tool('id', `echo ${uid}`);
    tool('sha256sum', `cat >/dev/null; echo '${CA_SHA}  -'`);
    tool('mktemp', `: > '${bin}/ca'; echo '${bin}/ca'`);
    if (curl) tool('curl', `case "$*" in *ca.pem*) : ;; *) echo 'echo "SCRIPT RAN: $*"' ;; esac`);
    if (wget && wgetFails) tool('wget', 'exit 4');
    else if (wget) tool('wget', `case "$*" in *ca.pem*) echo "WGET-CA $*" >&2 ;; *) echo "echo 'WGET $*'"; echo 'echo "SCRIPT RAN: $*"' ;; esac`);
    if (sudo) tool('sudo', 'echo "SUDO"; "$@"');
    for (const name of ['sh', 'cut', 'rm', 'cat']) fs.symlinkSync(require('child_process').execSync(`command -v ${name}`, { shell: '/bin/sh' }).toString().trim(), path.join(bin, name));
    const r = spawnSync('/bin/sh', ['-c', one], { env: { PATH: bin }, encoding: 'utf8' });
    fs.rmSync(bin, { recursive: true, force: true });
    return r.stdout + r.stderr;
}

function linuxCommandRuns(one, https) {
    const ran = https ? 'SCRIPT RAN: --ca-file' : `SCRIPT RAN: ${CODE}`;
    const asRoot = runLinuxCommand(one, { uid: 0, sudo: false });
    assert.ok(asRoot.includes(ran) && asRoot.includes(CODE) && !asRoot.includes('SUDO') && !asRoot.includes('WGET'), asRoot);
    const asUser = runLinuxCommand(one, { uid: 1000 });
    assert.ok(asUser.includes('SUDO') && asUser.includes('SCRIPT RAN'), asUser);
    const noSudo = runLinuxCommand(one, { uid: 1000, sudo: false });
    assert.ok(noSudo.includes('sudo is missing. Run this command as root (su -)') && !noSudo.includes('SCRIPT RAN'), noSudo);
    // curl and wget both there: curl
    const both = runLinuxCommand(one, { uid: 0, wget: true });
    assert.ok(both.includes(ran) && !both.includes('WGET'), both);
    // only wget (minimal Debian): the same script runs, with the same CA check over HTTPS
    const onlyWget = runLinuxCommand(one, { uid: 0, curl: false, wget: true });
    assert.ok(onlyWget.includes(ran) && onlyWget.includes('WGET -qO-'), onlyWget);
    if (https) {
        assert.ok(onlyWget.includes('WGET-CA -q --no-check-certificate -O ') && onlyWget.includes(`WGET -qO- --ca-certificate=`), onlyWget);
    }
    const asUserWget = runLinuxCommand(one, { uid: 1000, curl: false, wget: true });
    assert.ok(asUserWget.includes('SUDO') && asUserWget.includes(ran), asUserWget);
    // wget failing says so (wget -q prints nothing by itself) and nothing runs
    const wgetFails = runLinuxCommand(one, { uid: 0, curl: false, wget: true, wgetFails: true });
    assert.ok(wgetFails.includes('Omnia agent NOT installed: the download from Omnia failed') && !wgetFails.includes('SCRIPT RAN'), wgetFails);
    assert.ok(!wgetFails.includes('fingerprint mismatch'), wgetFails);
    // neither
    const neither = runLinuxCommand(one, { uid: 0, curl: false });
    assert.ok(neither.includes('curl and wget are missing') && !neither.includes('SCRIPT RAN'), neither);
}

// ---- 1. the commands, exactly
{
    const w = connect.commands('windows', 'http://192.168.1.10:8000', CODE);
    assert.strictEqual(w.one, `& ([scriptblock]::Create((irm 'http://192.168.1.10:8000/api/endpoint/install/windows.ps1'))) -Code '${CODE}'`);
    assert.strictEqual(w.manual, `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\omnia-install.ps1" -Code '${CODE}' -Package "$env:USERPROFILE\\Downloads\\omnia-agent.exe"`);
    const l = connect.commands('linux', 'http://192.168.1.10:8000', CODE);
    assert.strictEqual(l.one, LINUX_CHECKS + `if [ "$t" = curl ]; then curl -fsSL 'http://192.168.1.10:8000/api/endpoint/install/linux.sh'; ` +
        `else wget -qO- 'http://192.168.1.10:8000/api/endpoint/install/linux.sh' || ${WGET_FAILED}; fi | $s sh -s -- '${CODE}'; fi`);
    linuxCommandRuns(l.one, false);
    assert.strictEqual(l.manual, AS_ROOT + `$s sh ./omnia-install.sh --package ./omnia-agent '${CODE}'`);
    for (const cmd of [l.one, l.manual]) assert.strictEqual(require('child_process').spawnSync('/bin/sh', ['-n', '-c', cmd]).status, 0, cmd);
    for (const [os, base, code] of [['linux', 'http://x', "A'; rm -rf / #"], ['windows', "http://x'y", CODE], ['macos', 'http://x', CODE], ['linux', 'javascript:alert(1)', CODE]]) {
        assert.deepStrictEqual(connect.commands(os, base, code), { one: '', manual: '' }, `${os} ${base} ${code}`);
    }
    // http ignores the CA fingerprint
    assert.deepStrictEqual(connect.commands('linux', 'http://192.168.1.10:8000', CODE, CA_SHA), l);
}

// ---- 1b. HTTPS with a private CA: fingerprint first, then only that CA
{
    const B = 'https://192.168.1.10';
    const l = connect.commands('linux', B, CODE, CA_SHA);
    assert.strictEqual(l.one, LINUX_CHECKS + `c=$(mktemp) && if [ "$t" = curl ]; then curl -fsSk -o "$c" '${B}/api/endpoint/install/ca.pem'; ` +
        `else wget -q --no-check-certificate -O "$c" '${B}/api/endpoint/install/ca.pem' || { ${WGET_FAILED}; false; }; fi && ` +
        `if [ "$(sha256sum < "$c" | cut -d' ' -f1)" = '${CA_SHA}' ]; ` +
        `then if [ "$t" = curl ]; then curl -fsSL --cacert "$c" '${B}/api/endpoint/install/linux.sh'; ` +
        `else wget -qO- --ca-certificate="$c" '${B}/api/endpoint/install/linux.sh' || ${WGET_FAILED}; fi | $s sh -s -- --ca-file "$c" '${CODE}'; ` +
        `else echo 'Omnia CA fingerprint mismatch: nothing was run' >&2; fi; rm -f "$c"; fi`);
    assert.strictEqual(l.manual, AS_ROOT + `$s sh ./omnia-install.sh --package ./omnia-agent --ca-file ./omnia-ca.pem '${CODE}'`);
    // the command really runs in sh: root without sudo, a user with sudo, curl or wget, sudo or
    // both downloaders missing (D1)
    linuxCommandRuns(l.one, true);
    const w = connect.commands('windows', B, CODE, CA_SHA);
    assert.ok(!w.one.includes('\n') && w.one.startsWith("& { $ErrorActionPreference = 'Stop'; $u = 'https://192.168.1.10';"), w.one.slice(0, 80));
    // order: unverified CA download, fingerprint check (throw), only then the verified script
    const at = s => { const i = w.one.indexOf(s); assert.ok(i >= 0, s); return i; };
    assert.ok(at("if (-not ('OmniaTls2' -as [type])) { Add-Type") < at("[OmniaTls2]::GetUnverified($u + '/api/endpoint/install/ca.pem')"));
    assert.ok(at("[OmniaTls2]::GetUnverified($u + '/api/endpoint/install/ca.pem')") < at(`-ne '${CA_SHA}') { throw 'Omnia CA fingerprint mismatch: nothing was run' }`));
    assert.ok(at("throw 'Omnia CA fingerprint mismatch") < at("[OmniaTls2]::Get($u + '/api/endpoint/install/windows.ps1', $f)"));
    // a failure (a refused certificate above all) is ONE red line, no stack dump; the CA file still goes
    assert.ok(w.one.includes(`-Code '${CODE}' -CaFile $f } catch { $m = $_.Exception; if ($m.InnerException) { $m = $m.InnerException }; ` +
        "Write-Host ('Omnia agent NOT installed: ' + $m.Message) -ForegroundColor Red; $global:LASTEXITCODE = 1 } finally { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue } }"));
    assert.ok(!w.one.includes('[OmniaTls]') && !w.one.includes("'OmniaTls'"), 'the old class name is never used (a window may still hold it)');
    assert.strictEqual(w.one.split('GetUnverified(').length, 3, 'one unverified download (plus its definition)');
    assert.strictEqual(w.manual, `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\omnia-install.ps1" -Code '${CODE}' -Package "$env:USERPROFILE\\Downloads\\omnia-agent.exe" -CaFile "$env:USERPROFILE\\Downloads\\omnia-ca.pem"`);
    // the C# helper is the one the Windows script compiles, quote-free, brackets balanced
    const cs = connect.OMNIA_TLS_CS;
    assert.ok(read('backend/src/agent_install/install.ps1.tmpl').includes(`$OmniaTlsSource = '${cs}'`), 'same OmniaTls source as install.ps1.tmpl');
    assert.ok(!/['`$]/.test(cs) && /^[\x20-\x7e]+$/.test(cs));
    for (const [o, c] of [['{', '}'], ['(', ')'], ['[', ']']]) assert.strictEqual(cs.split(o).length, cs.split(c).length, o + c);
    assert.ok(cs.includes('RemoteCertificateNameMismatch') && cs.includes('X509ChainStatusFlags.UntrustedRoot') && cs.includes('Convert.ToBase64String(ca.RawData)'));
    // pinning as strict as before: Refusal returns null (accepted) only past every check
    assert.ok(cs.includes('public static class OmniaTls2{public static string Refused{get;private set;}'));
    assert.ok(cs.includes('(a,c,h,e)=>{why=Refusal(ca,site,c,h,e);return why==null;}') && cs.includes('catch(WebException x){if(why==null){throw;}Refused=why;throw new WebException(why,x);}'));
    assert.strictEqual(cs.split('return null;').length, 2, 'one way to accept');
    assert.ok(/if\(!pinned\)\{[^]*?return "The connection to Omnia is intercepted by another program \(certificate issued by "\+q\+top\.Issuer\+q\+"\)\. Add an exception for "\+site\+"\/\* in that program \(antivirus HTTPS scanning, proxy\) and run the command again\. Nothing was installed\.";\}/.test(cs));
    assert.ok(cs.includes('if((errors&SslPolicyErrors.RemoteCertificateNameMismatch)!=0){return "The address "+site+" does not match Omnia"+q+"s certificate'));
    assert.ok(cs.indexOf('if((errors&SslPolicyErrors.RemoteCertificateNameMismatch)!=0)') < cs.indexOf('return null;'));
    // C# 5 for Windows PowerShell 5.1 / .NET Framework ($"..." is excluded above): no ?. ?? nameof
    assert.ok(!/\?\.|\?\?|nameof\(/.test(cs), 'C# 5 only');
    // without a valid fingerprint there is no HTTPS command
    for (const sha of [undefined, '', 'xyz', CA_SHA.toUpperCase(), CA_SHA + "'"]) {
        assert.deepStrictEqual(connect.commands('linux', B, CODE, sha), { one: '', manual: '' }, String(sha));
        assert.deepStrictEqual(connect.commands('windows', B, CODE, sha), { one: '', manual: '' }, String(sha));
    }
}

(async () => {
    // ---- 2. Admin only
    const slot = { innerHTML: '' };
    admin = false;
    connect.attach(slot, { settings: { active: true } });
    assert.strictEqual(slot.innerHTML, '', 'nothing for non-Admins');
    admin = true;

    // ---- 3. the choice: agents off, then a package missing
    packagesReply = [{ platform: 'windows-x86_64', os: 'windows', available: true, sha256: SHA }, { platform: 'linux-x86_64', os: 'linux', available: false, sha256: null }];
    connect.state.packages = null;
    connect.attach(slot, { settings: { active: false } });
    await flush();
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.title')));
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.agents_off')));
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.http_warning')), 'plain HTTP warned');
    assert.strictEqual((slot.innerHTML.match(/disabled/g) || []).length, 2, 'both buttons off while the agents are off');
    connect.attach(slot, { settings: { active: true } });
    assert.strictEqual((slot.innerHTML.match(/\sdisabled\s/g) || []).length, 1, 'only Linux (no package) stays off');
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.no_package', { os: 'Linux' })));
    protocol = 'https:';
    connect.attach(slot, { settings: { active: true } });
    assert.ok(!slot.innerHTML.includes(E('endpoint.connect.http_warning')), 'no warning over HTTPS');
    protocol = 'http:';

    // ---- 4. choose Windows: a code, ONE command, the manual way with the SHA-256
    agentsReply = [{ id: 1, hostname: 'old-pc', os: 'windows', revoked: false }];
    await connect.choose('windows');
    const post = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual(post, ['POST', '/api/endpoint/agents/enrolment-codes', { os: 'windows' }]);
    const one = connect.commands('windows', 'http://192.168.1.10:8000', CODE).one;
    assert.ok(slot.innerHTML.includes(escapeHTML(one)), 'the one command is shown');
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.step_open_windows')));
    assert.ok(slot.innerHTML.includes(SHA), 'SHA-256 for the manual way');
    assert.ok(slot.innerHTML.includes('href="/api/endpoint/install/package/windows-x86_64" download="omnia-agent.exe"'));
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.waiting', { os: 'Windows' })));
    assert.strictEqual(timers.filter(Boolean).length, 1, 'polling started');

    // ---- 5. the old agent is not "new"; a Linux one is not this one; then the PC arrives
    await connect.poll();
    assert.strictEqual(connect.state.phase, 'waiting');
    agentsReply = agentsReply.concat([{ id: 2, hostname: 'srv', os: 'linux', revoked: false }]);
    await connect.poll();
    assert.strictEqual(connect.state.phase, 'waiting');
    const poll = calls.filter(c => c[0] === 'GET' && c[1] === '/api/endpoint/agents').pop();
    assert.ok(poll[2] && poll[2].background === true, 'polling does not keep the session alive');
    agentsReply = agentsReply.concat([{ id: 3, hostname: EVIL, os: 'windows', revoked: false }]);
    await connect.poll();
    assert.strictEqual(connect.state.phase, 'connected');
    assert.strictEqual(timers.filter(Boolean).length, 0, 'polling stopped');
    assert.strictEqual(loads, 1, 'the agents list is reloaded');
    connect.attach(slot, { settings: { active: true } });
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.connected', { host: EVIL })));
    assert.ok(!slot.innerHTML.includes(EVIL), 'hostname escaped');
    assert.ok(!slot.innerHTML.includes(CODE), 'the used code is gone');

    // ---- 6. an expired code goes back to the choice
    connect.cancel();
    await connect.choose('windows');
    connect.state.code.expires_at = Date.now() / 1000 - 1;
    await connect.poll();
    assert.strictEqual(connect.state.phase, 'expired');
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.expired')));
    assert.strictEqual(timers.filter(Boolean).length, 0);

    // ---- 6b. HTTPS: without the CA root no command and the way to add it; with it the fingerprint
    connect.cancel();
    protocol = 'https:';
    caReply = { available: false, file: 'omnia-ca.pem', sha256: null };
    connect.state.packages = null;
    connect.attach(slot, { settings: { active: true } });
    await flush();
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.ca_missing')) && slot.innerHTML.includes('agent_dist.sh --ca-from-caddy'));
    assert.ok(slot.innerHTML.includes('agent_dist.sh --ca root.crt'));
    assert.strictEqual((slot.innerHTML.match(/\sdisabled\s/g) || []).length, 2, 'no button without the CA root');
    const posts = calls.filter(c => c[0] === 'POST').length;
    await connect.choose('windows');
    assert.strictEqual(calls.filter(c => c[0] === 'POST').length, posts, 'no code is created');
    assert.strictEqual(connect.state.phase, 'idle');

    caReply = { available: true, file: 'omnia-ca.pem', sha256: CA_SHA };
    connect.state.packages = null;
    connect.attach(slot, { settings: { active: true } });
    await flush();
    assert.ok(!slot.innerHTML.includes(E('endpoint.connect.ca_missing')));
    await connect.choose('windows');
    assert.strictEqual(connect.state.phase, 'waiting');
    assert.ok(slot.innerHTML.includes(escapeHTML(connect.commands('windows', 'https://192.168.1.10', CODE, CA_SHA).one)), 'the HTTPS command is shown');
    assert.ok(slot.innerHTML.includes(CA_SHA) && slot.innerHTML.includes(E('endpoint.connect.ca_note')));
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.antivirus_windows', { url: 'https://192.168.1.10' })), 'antivirus hint on Windows over HTTPS');
    assert.ok(slot.innerHTML.includes('href="/api/endpoint/install/ca.pem" download="omnia-ca.pem"'), 'the manual way offers the CA');
    assert.ok(!slot.innerHTML.includes(E('endpoint.connect.http_warning')));
    connect.cancel();
    protocol = 'http:';

    // ---- 6c. a .local page: the commands use Omnia's LAN IP (plain HTTP only), with a note
    protocol = 'http:';
    caReply = { available: false, file: 'omnia-ca.pem', sha256: null };
    packagesReply = [{ platform: 'linux-x86_64', os: 'linux', available: true, sha256: SHA }];
    const base = (host, ip, proto = 'http:') => { pageHost = host; protocol = proto; return connect.installBase({ server_ip: ip }); };
    assert.strictEqual(base('omnia.local', '192.168.1.20'), 'http://192.168.1.20:8000');
    assert.strictEqual(base('OMNIA.LOCAL', '192.168.1.20'), 'http://192.168.1.20:8000');
    assert.strictEqual(base('omnia', '192.168.1.20'), 'http://192.168.1.20:8000', 'a name without a domain');
    assert.strictEqual(base('localhost', '192.168.1.20'), 'http://192.168.1.20:8000');
    assert.strictEqual(base('127.0.0.1', '192.168.1.20'), 'http://192.168.1.20:8000');
    for (const [host, ip, proto] of [['omnia.lan', '192.168.1.20'], ['192.168.1.10', '192.168.1.20'], ['omnia.example.org', '10.0.0.2'],
        ['omnia.local', null], ['omnia.local', '127.0.0.1'], ['omnia.local', "1.2.3.4'; id #"], ['omnia.local', '999.1.1.1'], ['omnia.local', '192.168.1.20', 'https:']]) {
        assert.strictEqual(base(host, ip, proto), proto === 'https:' ? `https://${host}` : `http://${host}:8000`, `${host} ${ip} ${proto}: the page's own address`);
    }
    pageHost = 'omnia.local';
    protocol = 'http:';
    serverIp = '192.168.1.20';
    connect.cancel();
    connect.state.packages = null;
    connect.attach(slot, { settings: { active: true } });
    await flush();
    await connect.choose('linux');
    assert.strictEqual(connect.state.phase, 'waiting');
    const viaIp = connect.commands('linux', 'http://192.168.1.20:8000', CODE).one;
    assert.ok(slot.innerHTML.includes(escapeHTML(viaIp)) && !slot.innerHTML.includes('omnia.local:8000/api'), 'the IP in the command');
    assert.ok(slot.innerHTML.includes(E('endpoint.connect.uses_ip', { url: 'http://192.168.1.20:8000' })), 'the note');
    assert.ok(slot.innerHTML.includes('href="http://192.168.1.20:8000/api/endpoint/install/linux.sh" download="omnia-install.sh"'), 'the manual script carries the IP too');
    assert.ok(slot.innerHTML.includes('href="/api/endpoint/install/package/linux-x86_64"'));
    connect.cancel();
    pageHost = '192.168.1.10';
    serverIp = '192.168.1.20';
    await connect.choose('linux');
    assert.ok(!slot.innerHTML.includes(E('endpoint.connect.uses_ip', { url: 'http://192.168.1.20:8000' })), 'no note with an IP page');
    assert.ok(slot.innerHTML.includes('href="/api/endpoint/install/linux.sh"'));
    connect.cancel();
    serverIp = null;

    // ---- 7. every key exists in every language
    for (const key of Object.keys(EN).filter(k => k.startsWith('endpoint.connect.'))) {
        for (const lang of Object.keys(LOCALES)) assert.ok(LOCALES[lang][key], `${lang} ${key}`);
    }
    console.log('endpoint connect UI: all tests passed');
})().catch(e => {
    console.error(e);
    process.exit(1);
});

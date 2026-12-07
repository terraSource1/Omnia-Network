// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: "Connect a PC or server" (Admin, session 20d), drawn inside the agents
// section of views/endpoint_agents.js (which calls `attach` after each of its renders).
// 1. choose Windows or Linux (only platforms whose package is on this server:
//    GET /api/endpoint/agents/install-packages);
// 2. Omnia creates a one-time code (POST /api/endpoint/agents/enrolment-codes) and shows ONE command
//    to paste (PowerShell as Administrator, or a terminal with sudo), plus "download and run by hand"
//    with the SHA-256; the code is only on the command line, never inside a served file;
// 3. it polls GET /api/endpoint/agents until a new agent of that OS appears, then shows
//    "Connected" with its name (hostnames come from the device: escaped).
// Over HTTPS Omnia sits behind a proxy with a private CA (Caddy tls internal): the command first
// downloads the CA root (install/ca.pem) WITHOUT checking TLS, compares its SHA-256 (of the file)
// with the fingerprint shown here to the logged-in Admin, stops on a mismatch, and only then
// downloads the script and the package checking TLS against exactly that CA (curl --cacert; on
// Windows the OmniaTls2 helper below, also in install.ps1.tmpl) and passes it on (--ca-file /
// -CaFile). HTTPS without a CA root on the server: no command, the page says how to add it.
// A refused certificate (antivirus HTTPS scanning, proxy, wrong address) ends in ONE red line that
// says why, never a PowerShell stack dump.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/';
    const POLL_MS = 4000;
    const PLATFORMS = {
        windows: { id: 'windows-x86_64', label: 'Windows', script: 'windows.ps1', scriptFile: 'omnia-install.ps1', file: 'omnia-agent.exe' },
        linux: { id: 'linux-x86_64', label: 'Linux', script: 'linux.sh', scriptFile: 'omnia-install.sh', file: 'omnia-agent' }
    };
    const CODE_RE = /^[A-Za-z0-9-]{8,64}$/;
    const ORIGIN_RE = /^https?:\/\/[A-Za-z0-9.\-:[\]]+$/;
    const SHA_RE = /^[0-9a-f]{64}$/;
    const CA_FILE = 'omnia-ca.pem';
    // C# 5 (Windows PowerShell 5.1 compiles it too): downloads checked against exactly the CA root
    // (chain and host name), per request, never the Windows store. Kept identical to install.ps1.tmpl.
    // A refusal says why (Refusal: another program's certificate, or the wrong address). Renamed from
    // OmniaTls because a PowerShell window cannot load a changed class under the same name.
    const OMNIA_TLS_CS = 'using System;using System.IO;using System.Net;using System.Net.Security;using System.Security.Cryptography.X509Certificates;public static class OmniaTls2{public static string Refused{get;private set;}static byte[] Fetch(string url,RemoteCertificateValidationCallback check){if((int)ServicePointManager.SecurityProtocol!=0){ServicePointManager.SecurityProtocol|=(SecurityProtocolType)3072;}HttpWebRequest r=(HttpWebRequest)WebRequest.Create(url);r.AllowAutoRedirect=false;r.ServerCertificateValidationCallback=check;using(HttpWebResponse s=(HttpWebResponse)r.GetResponse()){if((int)s.StatusCode!=200){throw new WebException(url+": HTTP "+(int)s.StatusCode);}using(Stream i=s.GetResponseStream()){using(MemoryStream o=new MemoryStream()){i.CopyTo(o);return o.ToArray();}}}}public static byte[] GetUnverified(string url){return Fetch(url,(a,c,h,e)=>true);}public static byte[] Get(string url,string caFile){X509Certificate2 ca=new X509Certificate2(caFile);string site=new Uri(url).GetLeftPart(UriPartial.Authority);string why=null;Refused=null;try{return Fetch(url,(a,c,h,e)=>{why=Refusal(ca,site,c,h,e);return why==null;});}catch(WebException x){if(why==null){throw;}Refused=why;throw new WebException(why,x);}}public static string Refusal(X509Certificate2 ca,string site,X509Certificate cert,X509Chain sent,SslPolicyErrors errors){string q=((char)39).ToString();if(cert==null||(errors&SslPolicyErrors.RemoteCertificateNotAvailable)!=0){return "The server at "+site+" sent no certificate. Nothing was installed.";}X509Chain b=new X509Chain();b.ChainPolicy.RevocationMode=X509RevocationMode.NoCheck;b.ChainPolicy.VerificationFlags=X509VerificationFlags.AllowUnknownCertificateAuthority;b.ChainPolicy.ExtraStore.Add(ca);if(sent!=null){foreach(X509ChainElement x in sent.ChainElements){b.ChainPolicy.ExtraStore.Add(x.Certificate);}b.ChainPolicy.ExtraStore.AddRange(sent.ChainPolicy.ExtraStore);}b.Build(new X509Certificate2(cert));int n=b.ChainElements.Count;bool pinned=n>1&&Convert.ToBase64String(b.ChainElements[n-1].Certificate.RawData)==Convert.ToBase64String(ca.RawData);foreach(X509ChainStatus st in b.ChainStatus){if(st.Status!=X509ChainStatusFlags.UntrustedRoot&&st.Status!=X509ChainStatusFlags.NoError){pinned=false;}}if(!pinned){X509Certificate top=cert;if(sent!=null&&sent.ChainElements.Count>0){top=sent.ChainElements[sent.ChainElements.Count-1].Certificate;}return "The connection to Omnia is intercepted by another program (certificate issued by "+q+top.Issuer+q+"). Add an exception for "+site+"/* in that program (antivirus HTTPS scanning, proxy) and run the command again. Nothing was installed.";}if((errors&SslPolicyErrors.RemoteCertificateNameMismatch)!=0){return "The address "+site+" does not match Omnia"+q+"s certificate (made for "+q+new X509Certificate2(cert).GetNameInfo(X509NameType.DnsName,false)+q+"). Open Omnia with that name, create a new command there and run it. Nothing was installed.";}return null;}}';

    const state = { slot: null, packages: null, ca: null, settings: null, phase: 'idle', os: null, code: null, baseline: [], agent: null, timer: null, busy: false };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    /** Omnia's address as this browser sees it, only when it cannot break a quoted command. */
    function origin() {
        const o = String(window.location && window.location.origin || '');
        return ORIGIN_RE.test(o) ? o : '';
    }

    function isHttps(base) {
        return /^https:/.test(String(base || ''));
    }

    const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

    /** A host name other devices often cannot resolve: `.local` (mDNS: it did not resolve from a
     *  Windows test PC), a name without a dot, localhost or a loopback address. */
    function localOnlyHost(host) {
        const h = String(host || '').toLowerCase();
        if (h.startsWith('[')) return h === '[::1]';
        if (IPV4_RE.test(h)) return h.startsWith('127.');
        return h === 'localhost' || h.endsWith('.local') || !h.includes('.');
    }

    /** The address in the install commands: the page's own, or over plain HTTP, when other devices
     *  could not resolve its name, Omnia's LAN IP from the code answer (`server_ip`) with the same
     *  port. Over HTTPS the name stays: the certificate is made for it. */
    function installBase(code) {
        const o = origin();
        const m = o.match(/^(http:\/\/)(\[[^\]]+\]|[^:]+)(:\d+)?$/);
        const ip = code && typeof code.server_ip === 'string' ? code.server_ip : '';
        if (!m || !localOnlyHost(m[2]) || !IPV4_RE.test(ip) || localOnlyHost(ip)) return o;
        return m[1] + ip + (m[3] || '');
    }

    /** Linux: as root the script runs directly, otherwise through sudo (a Debian installed with a
     *  root password has no sudo at all: collaudo 2026-11-17, D1). */
    const AS_ROOT = `s=; [ "$(id -u)" = 0 ] || s=sudo; `;
    /** ...downloads with curl, or with wget where curl is missing (a minimal Debian has only wget:
     *  collaudo 2026-11-18); `$t` says which. The one-line commands stop with a clear message when
     *  both, or sudo, are missing; they end with `fi`. */
    const LINUX_CHECKS = AS_ROOT +
        `t=; if command -v curl >/dev/null 2>&1; then t=curl; elif command -v wget >/dev/null 2>&1; then t=wget; fi; ` +
        `if [ -z "$t" ]; then echo 'Omnia agent NOT installed: curl and wget are missing. Install curl (apt install -y curl, dnf install -y curl or apk add curl) and run this command again' >&2; ` +
        `elif [ -n "$s" ] && ! command -v sudo >/dev/null 2>&1; then echo 'Omnia agent NOT installed: sudo is missing. Run this command as root (su -)' >&2; else `;
    /** wget -q prints nothing when it fails: this line says so. */
    const WGET_FAILED = `echo 'Omnia agent NOT installed: the download from Omnia failed (is it reachable from here?)' >&2`;

    /** Linux: `url` to stdout with curl or wget, checked against the CA file "$c" when `ca`. */
    function linuxGet(url, ca) {
        const curl = ca ? `curl -fsSL --cacert "$c" '${url}'` : `curl -fsSL '${url}'`;
        const wget = ca ? `wget -qO- --ca-certificate="$c" '${url}'` : `wget -qO- '${url}'`;
        return `if [ "$t" = curl ]; then ${curl}; else ${wget} || ${WGET_FAILED}; fi`;
    }

    /** The commands over HTTPS: check the CA root's fingerprint first, then trust only that CA. */
    function httpsCommands(os, base, code, caSha) {
        const p = PLATFORMS[os];
        const install = `${base}/api/endpoint/install/`;
        if (os === 'windows') {
            const dl = '$env:USERPROFILE\\Downloads\\';
            return {
                one: "& { $ErrorActionPreference = 'Stop'; $u = '" + base + "'; $f = Join-Path ([IO.Path]::GetTempPath()) ('omnia-ca-' + [guid]::NewGuid().ToString('N') + '.pem'); try { " +
                    "if (-not ('OmniaTls2' -as [type])) { Add-Type -IgnoreWarnings -TypeDefinition '" + OMNIA_TLS_CS + "' }; " +
                    "$b = [OmniaTls2]::GetUnverified($u + '/api/endpoint/install/ca.pem'); " +
                    "if (([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-', '') -ne '" + caSha + "') { throw 'Omnia CA fingerprint mismatch: nothing was run' }; " +
                    "[IO.File]::WriteAllBytes($f, $b); " +
                    "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([OmniaTls2]::Get($u + '/api/endpoint/install/" + p.script + "', $f)))) -Code '" + code + "' -CaFile $f " +
                    "} catch { $m = $_.Exception; if ($m.InnerException) { $m = $m.InnerException }; Write-Host ('Omnia agent NOT installed: ' + $m.Message) -ForegroundColor Red; $global:LASTEXITCODE = 1 " +
                    "} finally { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue } }",
                manual: `powershell -ExecutionPolicy Bypass -File "${dl}${p.scriptFile}" -Code '${code}' -Package "${dl}${p.file}" -CaFile "${dl}${CA_FILE}"`
            };
        }
        return {
            // the CA root unchecked (as curl -k), then its fingerprint, then only that CA
            one: LINUX_CHECKS + `c=$(mktemp) && if [ "$t" = curl ]; then curl -fsSk -o "$c" '${install}ca.pem'; ` +
                `else wget -q --no-check-certificate -O "$c" '${install}ca.pem' || { ${WGET_FAILED}; false; }; fi && ` +
                `if [ "$(sha256sum < "$c" | cut -d' ' -f1)" = '${caSha}' ]; ` +
                `then ${linuxGet(install + p.script, true)} | $s sh -s -- --ca-file "$c" '${code}'; ` +
                `else echo 'Omnia CA fingerprint mismatch: nothing was run' >&2; fi; rm -f "$c"; fi`,
            manual: AS_ROOT + `$s sh ./${p.scriptFile} --package ./${p.file} --ca-file ./${CA_FILE} '${code}'`
        };
    }

    /** The commands for `os` with the one-time `code`; empty strings for anything unexpected.
     *  Over HTTPS `caSha` (SHA-256 of Omnia's ca.pem) is required. */
    function commands(os, base, code, caSha) {
        const p = PLATFORMS[os];
        if (!p || !ORIGIN_RE.test(String(base || '')) || !CODE_RE.test(String(code || ''))) return { one: '', manual: '' };
        if (isHttps(base)) return SHA_RE.test(String(caSha || '')) ? httpsCommands(os, base, code, caSha) : { one: '', manual: '' };
        const script = `${base}/api/endpoint/install/${p.script}`;
        if (os === 'windows') {
            return {
                one: `& ([scriptblock]::Create((irm '${script}'))) -Code '${code}'`,
                manual: `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\${p.scriptFile}" -Code '${code}' -Package "$env:USERPROFILE\\Downloads\\${p.file}"`
            };
        }
        return {
            one: LINUX_CHECKS + `${linuxGet(script, false)} | $s sh -s -- '${code}'; fi`,
            manual: AS_ROOT + `$s sh ./${p.scriptFile} --package ./${p.file} '${code}'`
        };
    }

    function packageOf(os) {
        const id = PLATFORMS[os] && PLATFORMS[os].id;
        return (state.packages || []).find(p => p && p.platform === id) || null;
    }

    function commandBox(id, value, labelKey) {
        return `<div class="winrm-prepare-command">
                <textarea id="${esc(id)}" rows="3" readonly autocomplete="off" spellcheck="false" aria-label="${esc(t(labelKey))}">${esc(value)}</textarea>
                <button type="button" class="btn" data-on-click="Omnia.endpoint.connect.copy" data-args="${esc(JSON.stringify([id]))}">${esc(t('endpoint.connect.copy'))}</button>
            </div>`;
    }

    function httpWarning() {
        if (!window.location || window.location.protocol !== 'http:') return '';
        return `<p class="endpoint-warning" role="note">${esc(t('endpoint.connect.http_warning'))}</p>`;
    }

    /** The CA root's fingerprint when it is needed (HTTPS) and known; '' otherwise. */
    function caSha() {
        const sha = state.ca && state.ca.available ? String(state.ca.sha256 || '') : '';
        return SHA_RE.test(sha) ? sha : '';
    }

    /** HTTPS but no CA root on the server: devices could not check Omnia, so no command. */
    function caMissing() {
        return isHttps(origin()) && state.packages !== null && !caSha();
    }

    function renderCaMissing() {
        return `<div class="endpoint-warning" role="note">
                <p>${esc(t('endpoint.connect.ca_missing'))}</p>
                <p><code class="endpoint-code">backend/deploy/agent_dist.sh --ca-from-caddy</code></p>
                <p>${esc(t('endpoint.connect.ca_missing_file'))} <code class="endpoint-code">backend/deploy/agent_dist.sh --ca root.crt</code></p>
            </div>`;
    }

    function renderChoice() {
        const active = !!(state.settings && state.settings.active);
        const off = active ? '' : `<p class="endpoint-muted">${esc(t('endpoint.connect.agents_off'))}</p>`;
        const blocked = caMissing();
        const buttons = Object.keys(PLATFORMS).map(os => {
            const pkg = packageOf(os);
            const ready = active && !blocked && !state.busy && pkg && pkg.available;
            return `<button type="button" class="btn" ${ready ? '' : 'disabled'}
                    data-on-click="Omnia.endpoint.connect.choose" data-args="${esc(JSON.stringify([os]))}">${esc(t('endpoint.connect.choose', { os: PLATFORMS[os].label }))}</button>`;
        }).join('');
        const missing = Object.keys(PLATFORMS).filter(os => state.packages && !(packageOf(os) || {}).available)
            .map(os => `<p class="endpoint-muted">${esc(t('endpoint.connect.no_package', { os: PLATFORMS[os].label }))}</p>`).join('');
        return `<p class="endpoint-muted">${esc(t('endpoint.connect.intro'))}</p>${off}${blocked ? renderCaMissing() : ''}
            <div class="endpoint-actions">${buttons}</div>${missing}`;
    }

    function caLine() {
        return `<p class="endpoint-muted">${esc(t('endpoint.connect.ca_fingerprint'))} <code class="endpoint-code">${esc(caSha())}</code></p>`;
    }

    function renderManual(os, cmds, base) {
        const p = PLATFORMS[os];
        const pkg = packageOf(os) || {};
        const https = isHttps(origin());
        // the served script holds the address it was asked by: the IP one when the commands use it
        const scriptHref = (base === origin() ? '' : base) + BASE + 'install/' + p.script;
        const caLink = https ? `<a class="btn" href="${esc(BASE + 'install/ca.pem')}" download="${esc(CA_FILE)}">⬇ ${esc(CA_FILE)}</a>` : '';
        return `<details class="endpoint-connect-manual"><summary>${esc(t('endpoint.connect.manual'))}</summary>
                <ol>
                    <li>${esc(t('endpoint.connect.manual_download'))}
                        <div class="endpoint-actions">
                            <a class="btn" href="${esc(BASE + 'install/package/' + p.id)}" download="${esc(p.file)}">⬇ ${esc(p.file)}</a>
                            <a class="btn" href="${esc(scriptHref)}" download="${esc(p.scriptFile)}">⬇ ${esc(p.scriptFile)}</a>
                            ${caLink}
                        </div>
                        <p class="endpoint-muted">${esc(t('endpoint.connect.sha256'))} <code class="endpoint-code">${esc(pkg.sha256 || '—')}</code></p>
                        ${https ? caLine() : ''}
                    </li>
                    <li>${esc(t(os === 'windows' ? 'endpoint.connect.manual_run_windows' : 'endpoint.connect.manual_run_linux'))}
                        ${commandBox('endpoint-connect-manual-cmd', cmds.manual, 'endpoint.connect.command_label')}</li>
                </ol>
            </details>`;
    }

    function renderWaiting() {
        const os = state.os;
        const base = installBase(state.code);
        const cmds = commands(os, base, state.code && state.code.code, caSha());
        const https = isHttps(origin());
        const viaIp = base !== origin() ? `<p class="endpoint-muted" role="note">${esc(t('endpoint.connect.uses_ip', { url: base }))}</p>` : '';
        const expires = new Date(Number(state.code.expires_at) * 1000).toLocaleString();
        const where = os === 'windows' ? 'endpoint.connect.step_open_windows' : 'endpoint.connect.step_open_linux';
        return `<ol class="winrm-prepare-steps">
                <li>${esc(t(where))}</li>
                <li>${esc(t('endpoint.connect.step_paste'))}
                    ${commandBox('endpoint-connect-cmd', cmds.one, 'endpoint.connect.command_label')}
                    ${viaIp}
                    ${https ? `${caLine()}<p class="endpoint-muted">${esc(t('endpoint.connect.ca_note'))}</p>` : ''}
                    ${https && os === 'windows' ? `<p class="endpoint-muted">${esc(t('endpoint.connect.antivirus_windows', { url: origin() }))}</p>` : ''}</li>
                <li>${esc(t('endpoint.connect.step_wait'))}</li>
            </ol>
            <p class="endpoint-muted" role="status">⏳ ${esc(t('endpoint.connect.waiting', { os: PLATFORMS[os].label }))}</p>
            <p class="endpoint-muted">${esc(t('endpoint.connect.expires', { when: expires }))}</p>
            ${renderManual(os, cmds, base)}
            <div class="endpoint-actions">
                <button type="button" class="btn" data-on-click="Omnia.endpoint.connect.cancel">${esc(t('endpoint.connect.cancel'))}</button>
            </div>`;
    }

    function renderConnected() {
        return `<p class="endpoint-ok" role="status"><strong>✓ ${esc(t('endpoint.connect.connected', { host: state.agent ? state.agent.hostname : '' }))}</strong></p>
            <p class="endpoint-muted">${esc(t('endpoint.connect.connected_note'))}</p>
            <div class="endpoint-actions">
                <button type="button" class="btn" data-on-click="Omnia.endpoint.connect.cancel">${esc(t('endpoint.connect.another'))}</button>
            </div>`;
    }

    function html() {
        let body;
        if (state.phase === 'waiting' && state.code) body = renderWaiting();
        else if (state.phase === 'expired') body = `<p class="endpoint-bad" role="alert">${esc(t('endpoint.connect.expired'))}</p>${renderChoice()}`;
        else if (state.phase === 'connected') body = renderConnected();
        else body = renderChoice();
        return `<section class="endpoint-form endpoint-connect" aria-labelledby="endpoint-connect-title">
                <h4 id="endpoint-connect-title">🔌 ${esc(t('endpoint.connect.title'))}</h4>
                ${httpWarning()}
                <div aria-live="polite">${body}</div>
            </section>`;
    }

    function redraw() {
        if (!state.slot) return;
        state.slot.innerHTML = isAdmin() ? html() : '';
    }

    function stopPolling() {
        if (state.timer) window.clearInterval(state.timer);
        state.timer = null;
    }

    function isDetached() {
        return !state.slot || (typeof document !== 'undefined' && document.body && !document.body.contains(state.slot));
    }

    /** A new, not revoked agent of the chosen OS that was not there when the code was made. */
    function newAgent(agents) {
        const known = new Set(state.baseline);
        return (agents || []).find(a => a && !a.revoked && !known.has(Number(a.id)) && a.os === state.os) || null;
    }

    async function poll() {
        if (state.phase !== 'waiting') return stopPolling();
        if (isDetached()) return stopPolling();
        if (state.code && Date.now() / 1000 > Number(state.code.expires_at)) {
            stopPolling();
            state.phase = 'expired';
            state.code = null;
            return redraw();
        }
        const res = await Omnia.api.get(BASE + 'agents', { withStatus: true, background: true }).catch(() => null);
        if (!res || !res.ok || !res.data) return;
        const agent = newAgent(res.data.agents);
        if (!agent) return;
        stopPolling();
        state.phase = 'connected';
        state.agent = agent;
        state.code = null;
        toast(t('endpoint.connect.connected', { host: agent.hostname }), 'success');
        // the agents list redraws this panel too (attach)
        if (Omnia.endpoint.agents && typeof Omnia.endpoint.agents.load === 'function') await Omnia.endpoint.agents.load();
        else redraw();
    }

    async function loadPackages() {
        const res = await Omnia.api.get(BASE + 'agents/install-packages', { withStatus: true }).catch(() => null);
        state.packages = res && res.ok && Array.isArray(res.data.packages) ? res.data.packages : [];
        state.ca = res && res.ok && res.data.ca ? res.data.ca : null;
        redraw();
    }

    /** Called by the agents list after each render: the panel goes into the new slot. */
    function attach(slot, data) {
        state.slot = slot || null;
        if (data && data.settings) state.settings = data.settings;
        if (!isAdmin() || !state.slot) return;
        redraw();
        if (state.packages === null) {
            state.packages = [];
            loadPackages();
        }
    }

    async function choose(os) {
        if (!isAdmin() || state.busy || !PLATFORMS[os] || caMissing()) return;
        // the employee-monitoring notice comes before any install command (session 20a)
        if (Omnia.monitoringNotice && !(await Omnia.monitoringNotice.ensure('endpoint'))) return;
        state.busy = true;
        redraw();
        try {
            const list = await Omnia.api.get(BASE + 'agents');
            state.baseline = (list.agents || []).map(a => Number(a.id));
            const code = await Omnia.api.post(BASE + 'agents/enrolment-codes', { os });
            if (!code || !CODE_RE.test(String(code.code || ''))) throw new Error('no code');
            state.code = code;
            state.os = os;
            state.agent = null;
            state.phase = 'waiting';
            stopPolling();
            state.timer = window.setInterval(poll, POLL_MS);
        } catch (e) {
            console.debug('Endpoint connect: code not created', e);
            if (!e || e.status !== 403) toast(t('endpoint.connect.error'), 'error');
        }
        state.busy = false;
        redraw();
    }

    function cancel() {
        stopPolling();
        state.phase = 'idle';
        state.code = null;
        state.agent = null;
        redraw();
    }

    async function copy(elementId) {
        const el = document.getElementById(String(elementId));
        if (!el || !el.value) return;
        try {
            await navigator.clipboard.writeText(el.value);
            toast(t('endpoint.connect.copied'), 'success');
        } catch (e) {
            if (typeof el.select === 'function') el.select();
            toast(t('endpoint.connect.copy_failed'), 'warning');
        }
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.connect = { attach, choose, cancel, copy, poll, commands, installBase, state, OMNIA_TLS_CS };
})(window);

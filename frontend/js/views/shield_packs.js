// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Shield: the rule packs of a protection, ready to copy (session 12, VP3/VP5).
// The server builds every pack from validated values only (plain IPv4, IPv4/CIDR, port numbers,
// tcp|udp): `iptables_forward` (a Linux router/firewall in front of the device), `iptables_input`
// (on the Linux device itself), `nftables`, `windows_powershell` (on the Windows device itself) and
// `generic`, a structured {action, target, ports, allowed_sources} worded here through the locales
// for any other firewall. Each text pack ends with its removal commands after "# remove:": they are
// shown apart, with their own copy button, so the rules can be taken out again.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PACKS = [
        ['iptables_forward', 'shield.pack.iptables_forward', 'shield.pack.iptables_forward_hint'],
        ['iptables_input', 'shield.pack.iptables_input', 'shield.pack.iptables_input_hint'],
        ['nftables', 'shield.pack.nftables', 'shield.pack.nftables_hint'],
        ['windows_powershell', 'shield.pack.windows', 'shield.pack.windows_hint']
    ];
    const REMOVE_MARK = /^#\s*remove:\s*$/im;

    const esc = value => Omnia.shield.view.esc(value);

    // "rules\n# remove:\n# cmd" → { rules, removal } (removal without the leading "# ")
    function splitRemoval(text) {
        const match = REMOVE_MARK.exec(text);
        if (!match) return { rules: text.trim(), removal: '' };
        const removal = text.slice(match.index + match[0].length).split('\n')
            .map(line => line.replace(/^#\s?/, '')).filter(line => line.trim()).join('\n');
        return { rules: text.slice(0, match.index).trim(), removal };
    }

    function portList(ports) {
        return (Array.isArray(ports) ? ports : []).map(p => {
            const port = Number(Array.isArray(p) ? p[1] : p && p.port);
            const proto = (Array.isArray(p) ? p[0] : p && p.proto) === 'udp' ? 'udp' : 'tcp';
            return Number.isInteger(port) && port > 0 && port <= 65535 ? `${port}/${proto}` : '';
        }).filter(Boolean).join(', ');
    }

    // the generic description in the user's language
    function genericText(g) {
        if (!g || typeof g !== 'object') return '';
        const ports = portList(g.ports);
        const target = String(g.target || '');
        const sources = (Array.isArray(g.allowed_sources) ? g.allowed_sources : []).map(String).join(', ');
        if (!target || !ports) return '';
        if (g.action === 'block' || !sources) return t('shield.pack.generic_block', { target, ports });
        return t('shield.pack.generic_restrict', { target, ports, sources });
    }

    // [{label, hint, rules, removal}] from a protection's `rule_packs`
    function packsOf(result) {
        const raw = result && result.rule_packs && typeof result.rule_packs === 'object' ? result.rule_packs : {};
        const out = PACKS.filter(([key]) => typeof raw[key] === 'string' && raw[key].trim())
            .map(([key, label, hint]) => ({ label: t(label), hint: t(hint), ...splitRemoval(raw[key]) }));
        const generic = genericText(raw.generic);
        if (generic) out.push({ label: t('shield.pack.generic'), hint: t('shield.pack.generic_hint'), rules: generic, removal: t('shield.pack.generic_removal') });
        return out;
    }

    function copyButton(index, part) {
        return `<button type="button" class="btn sh-btn-small" data-on-click="Omnia.shield.proposal.copy" data-args="${esc(JSON.stringify([index, part]))}">${esc(t(part === 'removal' ? 'shield.copy_removal' : 'shield.copy'))}</button>`;
    }

    function render(packs) {
        return packs.map((p, i) => `<div class="sh-pack">
                <div class="sh-pack-head"><strong>${esc(p.label)}</strong>${copyButton(i, 'rules')}</div>
                <p class="sh-muted">${esc(p.hint)}</p>
                <pre class="sh-rule">${esc(p.rules)}</pre>
                ${p.removal ? `<details class="sh-removal"><summary>${esc(t('shield.pack.removal'))}</summary>
                    <div class="sh-pack-head"><span></span>${copyButton(i, 'removal')}</div>
                    <pre class="sh-rule">${esc(p.removal)}</pre></details>` : ''}
            </div>`).join('');
    }

    Omnia.shield = Omnia.shield || {};
    Omnia.shield.packs = { packsOf, render, splitRemoval, genericText };
})(window);

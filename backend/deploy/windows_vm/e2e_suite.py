#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Omnia session 8 - Windows end-to-end suite. Runs on the Omnia server against ONE Windows PC or VM.

Standard library only. It drives the Omnia API like the UI does; the steps that must happen on the PC
(drop the EICAR test file, pull the network cable, reboot) are asked on screen and confirmed with Enter.
Every test prints PASS / FAIL / SKIP with the id of E2E_TESTS.md; the exit code is the number of FAILs.

    OMNIA_URL=http://127.0.0.1:8000 OMNIA_USER=admin OMNIA_PASSWORD=... \\
    WINRM_HOST=192.168.1.50 WINRM_USER=omnia-winrm WINRM_PASSWORD=... WINRM_SHA256=<fingerprint> \\
    python3 backend/deploy/windows_vm/e2e_suite.py [--only W,A] [--defender-active] [--off-host 192.168.1.250]

--defender-active  the PC uses Microsoft Defender as its antivirus (the EICAR-via-Defender and the
                   Defender alarm tests need it; skipped on a PC protected by Avast or another product).
--off-host         an address on the LAN where no PC answers (W-ERR-OFF).
Passwords come from the environment only and are never printed.
"""
import argparse
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

RESULTS = []


class Omnia:
    def __init__(self, base):
        self.base = base.rstrip('/')
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={'Content-Type': 'application/json'})
        try:
            with self.opener.open(req, timeout=300) as r:
                return r.status, json.loads(r.read() or b'{}')
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b'{}')
            except ValueError:
                return e.code, {}

    def login(self, user, password):
        status, body = self.call('POST', '/api/login', {'username': user, 'password': password})
        if status != 200:
            sys.exit(f'login failed ({status}): {body.get("detail")}')


def result(test_id, ok, note=''):
    state = 'SKIP' if ok is None else ('PASS' if ok else 'FAIL')
    RESULTS.append((test_id, state))
    print(f'{state:4}  {test_id:16} {note}')


def ask(text):
    input(f'\n>>> {text}\n    Press Enter when done... ')


def env(name, required=True):
    value = os.environ.get(name, '')
    if required and not value:
        sys.exit(f'{name} is not set')
    return value


def add_host(omnia, name, host, port, user, password, sha256):
    status, body = omnia.call('POST', '/api/winrm/hosts', {
        'name': name, 'host': host, 'port': port, 'username': user, 'password': password,
        'cert_sha256': sha256 or '', 'enabled': False})
    if status != 200:
        sys.exit(f'host {name} not created ({status}): {body.get("detail")}')
    return body['id']


def check(omnia, host_id):
    status, body = omnia.call('POST', f'/api/winrm/hosts/{host_id}/check')
    return body if status == 200 else {'ok': False, 'error': f'http_{status}'}


def winrm_tests(omnia, args):
    host, user, password = env('WINRM_HOST'), env('WINRM_USER'), env('WINRM_PASSWORD')
    sha = env('WINRM_SHA256', required=False)
    omnia.call('PUT', '/api/winrm/settings', {'enabled': True})
    created = []
    try:
        good = add_host(omnia, 'e2e-good', host, 5986, user, password, sha)
        created.append(good)
        first = check(omnia, good)
        result('W-READ', first.get('ok') is True, f"protection={first.get('status', {}).get('protection')} error={first.get('error')}")
        status = first.get('status') or {}
        if status.get('protection') == 'other':
            result('W-OTHER-AV', not first.get('findings'), f"protected by {status.get('protected_by')!r}, findings={first.get('findings')}")
        else:
            result('W-OTHER-AV', None, 'Defender is the active antivirus here')

        for test_id, kwargs, expected in [
            ('W-ERR-CRED', {'password': password + 'x'}, {'wrong_credentials'}),
            ('W-ERR-CERT', {'sha256': ''}, {'certificate_invalid'}),
            ('W-ERR-CERTCHG', {'sha256': 'ab' * 32}, {'certificate_changed'}),
            ('W-ERR-PORT', {'port': 5999}, {'winrm_refused', 'firewall_blocked'}),
        ]:
            hid = add_host(omnia, f'e2e-{test_id.lower()}', host, kwargs.get('port', 5986), user, kwargs.get('password', password), kwargs.get('sha256', sha))
            created.append(hid)
            r = check(omnia, hid)
            result(test_id, r.get('ok') is False and r.get('error') in expected, f"error={r.get('error')}")
        if args.off_host:
            hid = add_host(omnia, 'e2e-off', args.off_host, 5986, user, password, sha)
            created.append(hid)
            r = check(omnia, hid)
            result('W-ERR-OFF', r.get('error') in {'pc_unreachable', 'no_route', 'timeout'}, f"error={r.get('error')}")
        else:
            result('W-ERR-OFF', None, 'no --off-host given')

        ask('On the PC: block TCP 5986 in Windows Firewall (Disable-NetFirewallRule -DisplayName "Omnia WinRM HTTPS (test)")')
        r = check(omnia, good)
        result('W-ERR-FW', r.get('error') in {'firewall_blocked', 'pc_unreachable', 'timeout'}, f"error={r.get('error')}")
        ask('On the PC: re-enable the rule (Enable-NetFirewallRule -DisplayName "Omnia WinRM HTTPS (test)")')
        ask('On the PC: stop WinRM (Stop-Service WinRM)')
        r = check(omnia, good)
        result('W-ERR-OFFSVC', r.get('ok') is False and r.get('error') in {'winrm_refused', 'firewall_blocked'}, f"error={r.get('error')}")
        ask('On the PC: start WinRM again (Start-Service WinRM)')

        if not args.defender_active:
            for test_id in ('W-EICAR', 'W-DEF-OFF', 'W-RT-OFF', 'W-SIG-OLD'):
                result(test_id, None, 'needs a PC/VM where Defender is the active antivirus')
            return
        ask('On the PC: run e2e_pc.ps1 -Action Eicar (writes the EICAR test file into C:\\OmniaTest)')
        started = time.time()
        omnia.call('POST', f'/api/winrm/hosts/{good}/scan', {'type': 'quick'})
        found = False
        while time.time() - started < 600 and not found:
            time.sleep(10)
            check(omnia, good)
            _, listing = omnia.call('GET', '/api/winrm/hosts')
            mine = next((h for h in listing.get('hosts', []) if h.get('id') == good), {})
            found = any('EICAR' in (d.get('name') or '').upper() for d in mine.get('detections', []))
        result('W-EICAR', found and time.time() - started <= 60 + scan_time(omnia, good), f'after {time.time() - started:.0f} s')
        for test_id, step in [('W-RT-OFF', 'Set-MpPreference -DisableRealtimeMonitoring $true (Tamper Protection off first)'),
                              ('W-DEF-OFF', 'turn Defender off (Group Policy "Turn off Microsoft Defender Antivirus", reboot)'),
                              ('W-SIG-OLD', 'use a VM snapshot whose signatures are older than 3 days, network off')]:
            ask(f'On the PC: {step}')
            r = check(omnia, good)
            code = {'W-RT-OFF': 'realtime_off', 'W-DEF-OFF': 'defender_off', 'W-SIG-OLD': 'signatures_old'}[test_id]
            result(test_id, code in (r.get('findings') or []), f"findings={r.get('findings')}")
            ask('On the PC: undo that change')
    finally:
        for hid in created:
            omnia.call('DELETE', f'/api/winrm/hosts/{hid}')


def scan_time(omnia, host_id):
    """Seconds Defender spent scanning (the 1-minute criterion counts from the end of the scan)."""
    _, listing = omnia.call('GET', '/api/winrm/hosts')
    h = next((h for h in listing.get('hosts', []) if h.get('id') == host_id), {})
    start, end = h.get('scan_started_at'), h.get('scan_finished_at')
    return (end - start) if start and end else 0


def agent_of(omnia, hostname):
    _, body = omnia.call('GET', '/api/endpoint/agents')
    return next((a for a in body.get('agents', []) if (a.get('hostname') or '').lower() == hostname.lower() and not a.get('revoked')), None)


def wait_for(predicate, seconds, step=5):
    end = time.time() + seconds
    while time.time() < end:
        value = predicate()
        if value:
            return value
        time.sleep(step)
    return None


def agent_tests(omnia, args):
    hostname = env('AGENT_HOSTNAME')
    omnia.call('PUT', '/api/endpoint/settings', {'enabled': True})
    status, code = omnia.call('POST', '/api/endpoint/agents/enrolment-codes', {'os': 'windows'})
    _, key = omnia.call('GET', '/api/endpoint/signing-key')
    print(f"\nEnrolment code (one time): {code.get('code')}\nPublic key: {key.get('public_key')}")
    ask('On the PC: $env:OMNIA_ENROL_CODE=<code above>; install_agent.ps1 -Server <Omnia URL> -PublicKey <key above> '
        '-Sha256 <hash printed by "omnia_backend_rust sign omnia-agent.exe"> -CertSha256 <SHA-256 of the Omnia TLS certificate>')
    agent = wait_for(lambda: agent_of(omnia, hostname), 120)
    result('A-INSTALL', agent is not None, f"agent id={agent and agent.get('id')}")
    if not agent:
        return
    health = wait_for(lambda: (agent_of(omnia, hostname) or {}).get('health'), 180) or {}
    result('A-HEALTH', bool(health), json.dumps(health)[:200])
    result('A-SIGNATURE', health.get('bundle_status') == 'valid', f"bundle={health.get('bundle_status')} version={health.get('bundle_version')}")
    ram, cpu = health.get('ram_mb'), health.get('cpu_percent')
    result('A-RAM-CPU', ram is not None and ram <= 60 and (cpu or 0) <= 25, f'ram={ram} MB cpu={cpu} %')

    ask('On the PC: e2e_pc.ps1 -Action Eicar, then "C:\\Program Files\\Omnia\\omnia-agent.exe" scan-once')
    started = time.time()
    hit = wait_for(lambda: any('eicar' in (h.get('rule_id') or '').lower() and (h.get('hostname') or '').lower() == hostname.lower()
                               for h in omnia.call('GET', '/api/endpoint/scan-hits')[1].get('hits', [])), 60)
    result('A-EICAR', bool(hit), f'{time.time() - started:.0f} s')

    ask('On the PC: disconnect the network, run e2e_pc.ps1 -Action Eicar2 and scan-once, wait 2 minutes, reconnect')
    hit = wait_for(lambda: len([h for h in omnia.call('GET', '/api/endpoint/scan-hits')[1].get('hits', [])
                                if (h.get('hostname') or '').lower() == hostname.lower()]) >= 2, 300)
    result('A-NETLOSS', bool(hit), 'queued results resent after the network came back')

    ask('Reboot the PC and wait for the desktop')
    before = (agent_of(omnia, hostname) or {}).get('last_seen') or 0
    seen = wait_for(lambda: ((agent_of(omnia, hostname) or {}).get('last_seen') or 0) > before + 30, 600)
    result('A-REBOOT', bool(seen), 'heartbeat after reboot')

    ask('On the Omnia server: change a rule file under backend/rules/yara/omnia/ (or the hash feeds update), then wait')
    old = health.get('bundle_version')
    newer = wait_for(lambda: ((agent_of(omnia, hostname) or {}).get('health') or {}).get('bundle_version') not in (None, old), 3 * 3600, 60)
    result('A-RULE-UPDATE', bool(newer), f'bundle {old} -> {newer and "new"}')

    ask('On the PC: replace C:\\ProgramData\\Omnia\\rules.bundle.json with a copy whose content was changed by one byte, restart the service')
    bad = wait_for(lambda: ((agent_of(omnia, hostname) or {}).get('health') or {}).get('bundle_status') in ('signature_invalid', 'missing'), 300)
    result('A-SIG-REJECT', bool(bad), 'tampered bundle refused')

    ask('On the PC: uninstall_agent.ps1; in Omnia revoke the agent')
    result('A-UNINSTALL', None, 'check on the PC: no OmniaAgent service, no C:\\Program Files\\Omnia, no C:\\ProgramData\\Omnia')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--only', default='W,A', help='W (WinRM), A (agent) or both')
    p.add_argument('--defender-active', action='store_true')
    p.add_argument('--off-host', default='')
    args = p.parse_args()
    omnia = Omnia(env('OMNIA_URL'))
    omnia.login(env('OMNIA_USER'), env('OMNIA_PASSWORD'))
    parts = {x.strip().upper() for x in args.only.split(',')}
    if 'W' in parts:
        winrm_tests(omnia, args)
    if 'A' in parts:
        agent_tests(omnia, args)
    fails = sum(1 for _, s in RESULTS if s == 'FAIL')
    print(f"\n{len(RESULTS)} tests: {sum(1 for _, s in RESULTS if s == 'PASS')} pass, {fails} fail, {sum(1 for _, s in RESULTS if s == 'SKIP')} skip")
    sys.exit(min(fails, 100))


if __name__ == '__main__':
    main()

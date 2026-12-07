# Security policy

## Status

Omnia is in active development and has no stable release yet. Run it only inside a trusted network.

- The binary listens on `0.0.0.0:8000` unless `OMNIA_GATEWAY_ADDR` says otherwise. **Do not expose
  Omnia to the internet.** On any address other than loopback, Omnia serves HTTPS on that same port
  with its own local certificate authority (`data/tls/`; install `ca.crt` on the clients from
  *Configuration → System → HTTPS*). Plain HTTP from another machine is redirected to HTTPS and
  password routes refuse it. `OMNIA_HTTPS=off` turns it off and `OMNIA_HTTPS=on` forces it on loopback.
  You can instead put an HTTPS reverse proxy in front and let Omnia listen on loopback only
  (`backend/deploy/https/README.md`, `omnia-gateway-loopback.conf`).
  Set `OMNIA_TRUSTED_PROXY` to the proxy's address (e.g. `127.0.0.1`): `X-Forwarded-For` is read
  only from those peers (its last entry, when it is an IP address) and ignored from anyone else.
- A local administrator console trusts requests from the loopback address (with a loopback `Host`
  header). Keep this in mind before putting a proxy on the same machine.
- Omnia scans networks and devices. Use it only on networks and devices you are authorised to scan.
- Omnia is not a medical device; see `TRADEMARKS.md`, "Medical equipment".

## Reporting a vulnerability

Please report vulnerabilities **privately**, never in public issues, pull requests or discussions:

- use GitHub's private vulnerability reporting on the Omnia repository ("Security" tab → "Report a
  vulnerability"), or
- write to `security@<to be set at release>` (the address is published with the first public
  release; until then use the GitHub form).

The same contact is published in machine-readable form at `/.well-known/security.txt` of every Omnia
installation (RFC 9116, file `frontend/.well-known/security.txt`).

Include:

- the Omnia version (Settings → Updates) or the commit;
- the system (Linux, Windows, Docker…) and how Omnia is reached (loopback, LAN, behind a proxy);
- how to reproduce the problem, and the impact you expect;
- whether you want to be credited, and under which name.

Please test only on installations that are yours, do not access or change other people's data, and
keep the details private until the advisory is published.

## What happens next

The project is maintained by one person, so the times below are targets, not a contract. The full
process, including the security release and the case of a compromised release key, is in
`docs/SECURITY_RESPONSE.md`.

| Step | Target |
|---|---|
| Acknowledge the report | within 3 working days |
| Assess it: confirmed or rejected, with a severity (CVSS) | within 7 days |
| Fix: release for critical problems | within 7 days of the assessment |
| Fix: release for high problems | within 30 days |
| Fix: release for medium and low problems | next planned release, at most 90 days |
| Disclose: public advisory | with the fixed release, at most 90 days after the report unless agreed otherwise |

Fixes are announced together with the release that fixes them, as a GitHub security advisory (with a
CVE when it applies). Reporters are credited unless they ask not to be.

## Supported versions

Until the first stable release (version `0.x`), only the latest release (and the latest commit on the
default branch) receives fixes. From version 1.0, the latest release and the previous one receive
security fixes (`docs/SECURITY_RESPONSE.md`, section 5).

## Signed releases

Every release, rules bundle and customisation pack is signed with the project's Ed25519 release key;
installations refuse anything whose signature does not verify with one of the two public keys built
into the program (the release key and a reserve key kept offline). See `docs/RELEASING.md`.

## Scope

In scope: the Omnia server (`backend/`), the web interface (`frontend/`), the endpoint and server
agents, the release and update tooling, and the signed update packages.

Out of scope: problems that need an attacker who already has an Administrator account or root on the
Omnia machine, findings from automated scanners without a demonstrated impact, missing hardening on
an installation that is exposed to the internet against this policy, and vulnerabilities in third-party
devices that Omnia merely reports (report those to their makers).

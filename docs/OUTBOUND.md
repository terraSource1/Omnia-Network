# Outbound traffic

Omnia on a fresh install connects to **no internet host** until an administrator agrees in the first-run
wizard (ADR 0001, sections 1 and 6). This page lists every destination, what contacts it and which setting or
switch enables it. Two things must be on for a download: the **setting** (the administrator's consent, stored in the
database) and the **switch** (an operator's `OMNIA_*` variable or `omnia.toml` key, on by default; `off` removes the
feature from the process). See [CONFIGURATION.md](CONFIGURATION.md).

| Setting | Switch | Master |
|---|---|---|
| `egress_threat_feeds` | `OMNIA_THREAT_FEEDS` | the first-run master switch for outbound consent |
| `egress_threat_news` | `OMNIA_THREAT_NEWS` | |
| `egress_vuln_lists` | `OMNIA_VULN` | |
| `egress_update_check` | `OMNIA_UPDATES` | |
| `egress_rules_auto` | `OMNIA_UPDATES` | |

## How a request leaves

Every client for an internet host is built by `backend/src/http_client.rs`:

- `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (also lower case) are honoured. Loopback and `NO_PROXY` hosts go direct.
  A value that is not a URL is ignored with a warning.
- HTTPS only.
- A redirect is followed only to the same host, over HTTPS, at most 3 times. Any other redirect is returned to the code
  as the 3xx answer, so a feed cannot send Omnia to another host.
- Connect timeout 10 s, silence timeout 60 s, plus a total timeout set by each caller.

Clients for the operator's own network (device scans, SNMP, SSH, WinRM, service checks, the Wazuh connector,
admin-defined webhooks, the Agent Shield broker) do not use a proxy: their targets are inside the network, and
webhook addresses are checked and pinned against SSRF before the connection.

## Internet destinations

| Host | Contacted by | Enabled by |
|---|---|---|
| `feodotracker.abuse.ch`, `www.spamhaus.org` | threat feeds (`threat_feeds.rs`) | `egress_threat_feeds`, `OMNIA_THREAT_FEEDS` |
| `www.cisa.gov` (KEV), `raw.githubusercontent.com` (CISA CSAF), `www.ncsc.gov.uk`, `wid.cert-bund.de`, `www.acn.gov.it`, `cert.europa.eu`, `www.jpcert.or.jp`, `www.cyber.gc.ca`, `euvdservices.enisa.europa.eu`, `api.github.com` (advisories), `isc.sans.edu` | threat news sources (`threat_news/`) | `egress_threat_news`, `OMNIA_THREAT_NEWS` |
| `www.cisa.gov` (RSS), `www.cyber.gov.au` | optional threat news sources | an Admin turns the source on |
| `nvd.nist.gov`, `www.cisa.gov`, `storage.googleapis.com` (OSV), `codeload.github.com` | CVE and KEV lists (`vuln/feeds.rs`) | `egress_vuln_lists`, `OMNIA_VULN`, and an Admin switches the lists on |
| `www.cisa.gov` | live KEV harvest (`crawler_routes.rs`) | an Admin action |
| `mb-api.abuse.ch` | MalwareBazaar hash list | `OMNIA_ABUSECH_AUTH_KEY` set |
| `api.github.com` | update check (`updates/`) | `egress_update_check`, `OMNIA_UPDATES` |
| `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | the update package and the rules bundle | an Admin applies an update; `egress_rules_auto` for automatic rules |
| `api.telegram.org` | Telegram alert channel | an Admin adds the channel |
| `*.amazonaws.com`, `login.microsoftonline.com`, `management.azure.com`, `oauth2.googleapis.com`, `*.googleapis.com`, `api.hetzner.cloud` | cloud sync (`cloud/`) | an Admin adds a cloud account; `OMNIA_CLOUD` |

## Destinations the administrator names

| Destination | Contacted by |
|---|---|
| Webhook URLs | alert channel `webhook` (no proxy, address pinned) |
| SMTP server | e-mail alerts, digests, reports |
| Wazuh URL | the Wazuh connector (60 s) |
| Devices and servers of the inventory | pinger, scans, SNMP, SSH, WinRM, service checks |
| Hosts on an Agent Shield allow-list | the Agent Shield egress proxy during an agent run |

DNS goes through the system resolver. Omnia sends no telemetry, makes no NTP request and looks up no public address.

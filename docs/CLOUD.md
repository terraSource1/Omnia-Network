# Omnia Cloud: a read-only check of the company's cloud accounts

Many small companies run a few machines, a database or a storage bucket at a cloud provider next to
their office network. Omnia Cloud shows them in Omnia beside the LAN and flags the classic dangerous
mistakes: a management port open to the whole Internet, a public bucket or snapshot, a database
anyone can reach, the main account without two-factor login, old access keys, no audit log.

It does three things:

1. **Reads** each account with a **read-only** key: virtual machines, public IPs, firewalls, disks and
   snapshots, databases, storage buckets, access keys, the main account itself and the audit log.
2. **Checks** what it read with 13 fixed rules (no AI, no guessing) and raises an alert for each new
   HIGH or CRITICAL problem.
3. **Links** each cloud machine to the devices and server agents Omnia already knows (same IP, host
   name or instance id), so a vulnerability the agent found on a cloud machine shows up here too.

**Omnia never changes anything in the cloud.** The code only contains read calls; it never starts,
stops, tags, blocks, changes or deletes anything. Fixing a problem is done by you, in the provider's
console.

Supported providers: Amazon Web Services (AWS), Microsoft Azure, Google Cloud and Hetzner Cloud.

Code: `backend/src/cloud/` (`aws/`, `azure.rs`, `gcp.rs`, `hetzner.rs` read; `rules.rs` checks;
`sync.rs` stores; `link.rs` links; `routes.rs` serves `/api/cloud/…`; `http.rs` is the only HTTP
client). UI: the **Cloud** entry of the menu, next to the hardware inventory
(`frontend/js/views/cloud_*.js`, `frontend/css/cloud.css`), for Administrators only.

## Who can use it

Only Administrators (and IT Managers, who have the same level). Every `/api/cloud/` route is
Admin-only, reads included: the page holds the keys of the company's cloud accounts and the map of
its weak points. Other users do not see the menu entry.

## What is read

Omnia reads each account every 6 hours, one account at a time, and right away with **Check now**.
With no account configured nothing runs. `OMNIA_CLOUD=off` switches the job off.

| Provider | What Omnia reads (read calls only) |
|---|---|
| AWS | identity (`sts:GetCallerIdentity`); EC2 regions, instances, security groups, volumes, snapshots (owned by the account, plus whether each one is shared publicly), Elastic IPs; S3 buckets with their public-access status and encryption; IAM account summary (main account MFA and keys), users, access keys and their last use; RDS databases (public, encrypted); CloudTrail trails and their status |
| Azure | virtual machines, disks, snapshots; public IPs, network security groups and their rules, network cards (to know which VM they belong to); storage accounts (public blob access, encryption); SQL servers and their firewall rules; activity-log export (audit log) |
| Google Cloud | Compute instances, firewall rules, disks, snapshots; Cloud Storage buckets and whether `allUsers` / `allAuthenticatedUsers` can read them; Cloud SQL instances and their authorised networks; the project's audit-log configuration |
| Hetzner | servers, primary and floating IPs, firewalls and the servers they apply to, volumes |

What is kept: for each resource a few normalised fields (state, size, IPs, encryption, public or not,
firewall rules…), never the raw answer of the provider. At most 5,000 resources per account (1,000 in
the low-memory profile `OMNIA_PROFILE=lite`). Nothing is kept in memory between two checks.

**Not checked is not fine.** When the key cannot read something (missing permission, provider
error), that part is listed under **Not checked** with the reason, and no rule treats it as safe. A
value that could not be read is shown as "not readable", never as "no".

## How to create a read-only key

Create a key used **only** by Omnia, with **only** read permissions. **Never give it a permission that
can change anything**: Omnia does not need one, and a key that can write is a danger if it is ever
stolen. Then open **Cloud → Add account**, choose the provider, give the account a name and paste the
key. Omnia tests the key before saving it.

### Amazon Web Services (AWS)

1. In the AWS console open **IAM → Users → Create user**. Name it, for example, `omnia-readonly`.
   Do not give it access to the console.
2. On the permissions page choose **Attach policies directly** and tick only the AWS managed policy
   **`SecurityAudit`** (or **`ReadOnlyAccess`**). Nothing else.
3. Open the new user → **Security credentials → Create access key**. Choose "Third-party service"
   (or "Other"), confirm, and copy the **Access key ID** and the **Secret access key** (the secret is
   shown only once).
4. In Omnia paste both. **Regions**: leave empty to check every region enabled in the account, or
   write the regions you use, one per line (for example `eu-central-1`).

Do not use the main (root) account's keys: Omnia flags them as a critical problem.

### Microsoft Azure

1. In the Azure portal open **Microsoft Entra ID → App registrations → New registration**. Name it,
   for example, `omnia-readonly`, and register it. On its overview page copy the
   **Directory (tenant) ID** and the **Application (client) ID**.
2. In the app open **Certificates & secrets → Client secrets → New client secret**. Choose an expiry
   and copy the secret's **Value** (shown only once; not the "Secret ID").
3. For each subscription Omnia should check: **Subscriptions → (the subscription) → Access control
   (IAM) → Add → Add role assignment**, role **Reader**, member: the app. Only **Reader**.
4. In Omnia paste the tenant ID, the client ID, the subscription IDs (one per line) and the secret.

When the secret expires, edit the account in Omnia and paste the new one.

### Google Cloud

1. In the Google Cloud console open **IAM & Admin → Service accounts → Create service account**.
   Name it, for example, `omnia-readonly`.
2. Give it the role **Viewer** on each project Omnia should check, and if your organisation allows it
   also **Security Reviewer** (without it some parts, such as bucket permissions, are listed as not
   checked).
3. Open the service account → **Keys → Add key → Create new key → JSON**. A file is downloaded.
4. In Omnia paste the **whole content** of the JSON file and the **project IDs**, one per line (the
   ID, for example `my-company-prod`, not the display name). Then delete the downloaded file from
   your computer.

### Hetzner Cloud

1. In the Hetzner Cloud Console open the project → **Security → API tokens → Generate API token**.
2. Choose the permission **Read** (never "Read & Write") and copy the token (shown only once).
3. In Omnia paste the token. A Hetzner token covers one project: add one account per project.

### Changing or removing a key

- **Edit** shows the name and the settings, never the saved key. Leave every key field empty to keep
  it, or fill them all to replace it.
- **Test key** asks the provider who the key belongs to, nothing more.
- **Delete** removes the account from Omnia together with its saved key, its inventory and its
  problems. Nothing changes in the cloud account itself; remember to delete the key at the provider
  too.

## The rules

Each rule looks at the normalised fields only, the same way for every provider. A problem is one row
per account, resource and rule; it is **resolved** when a complete read no longer shows it, and
reopened if it comes back. A new HIGH or CRITICAL problem raises one alert in the threat center (and
through the alert channels set up there); it is raised again only if the problem reopens.

| Rule | Severity | When it fires | What to do |
|---|---|---|---|
| Management or database port open to the whole Internet (`mgmt_port_open`) | HIGH (MEDIUM if the firewall is attached to nothing) | an inbound rule from `0.0.0.0/0` or `::/0` on 22, 23, 3389, 5900, 3306, 5432, 1433, 1521, 27017, 6379, 9200, 11211, or on all ports | allow these ports only from the office or VPN addresses, or close them and use a VPN |
| Machine with a public IP and no firewall (`no_firewall`) | MEDIUM | a VM with a public IP and no firewall or security group | attach one that allows only the ports you need |
| Public storage bucket (`bucket_public`) | HIGH | the bucket can be read by anyone | turn off public access; share single files with expiring links |
| Public disk snapshot (`snapshot_public`) | HIGH | the snapshot can be copied by anyone | make it private or delete it |
| Database open to the whole Internet (`database_public`) | HIGH | the database is public or allows `0.0.0.0/0` | turn off public access, allow only your servers and VPN |
| Main account without two-factor login (`root_no_mfa`) | CRITICAL | the main (root) account has no MFA | turn on MFA now |
| Access keys on the main account (`root_access_keys`) | CRITICAL | the main account has access keys | delete them; use separate users or roles |
| Access key older than 90 days (`key_old`) | MEDIUM | an active key older than 90 days | create a new key, switch the programs, delete the old one |
| Access key not used for a long time (`key_unused`) | LOW | an active key unused for 90 days, or never used and older than 30 days | deactivate it, then delete it |
| Unencrypted disk or snapshot (`disk_unencrypted`) | MEDIUM | encryption is off | turn on encryption by default, move the data to an encrypted copy |
| Unencrypted database (`database_unencrypted`) | MEDIUM | storage encryption is off | create an encrypted copy and move the application to it |
| Audit log off or incomplete (`audit_log_off`) | HIGH (MEDIUM if it covers only some regions) | no audit log is enabled | turn on the provider's audit log for every region, keep it a year |
| Cloud machine with an already exploited vulnerability (`vm_exploited_vuln`) | HIGH | the Omnia server agent on a linked machine found a vulnerability on the CISA KEV list | update the software today, limit who can reach the machine meanwhile |

The cloud problems also appear in the compliance evidence pack and in the PDF report.

## Server agent on cloud machines

The cloud check sees how a machine is set up from the outside. To see what runs **inside** it (load,
disks, installed software and its vulnerabilities), install the Omnia server agent on your cloud
machines too, with the same instruction as on the **Server** page ("Connect Remote Server"). The
machines must be able to reach Omnia, for example through your VPN; Omnia itself never has to be
published on the Internet. Once the agent reports, the cloud machine is linked to it, and an already
exploited vulnerability it finds raises the `vm_exploited_vuln` problem.

## Limits

- **No problems found is not "safe".** When nothing is open the page says "no problems found by these
  rules" and lists the rules. The rules cover common dangerous settings; they do not prove an account
  is secure or compliant with any standard.
- **Only what the key can read.** Missing permissions are shown as "not checked", with the reason.
- **Only these providers and these resources.** Other services (Kubernetes clusters, serverless
  functions, DNS, other providers) are not read.
- **A snapshot in time.** The check runs every 6 hours; a change made in between shows at the next
  check (or after **Check now**).
- **Omnia does not fix anything.** It reads, flags and explains what to do.
- **Limits per account:** 5,000 resources (1,000 in the Lite profile). Above that the rest is not
  read.

## Privacy and security

- **Nothing leaves Omnia** except HTTPS calls to the providers' official API hosts, fixed in the code:
  `*.amazonaws.com`, `login.microsoftonline.com`, `management.azure.com`, `oauth2.googleapis.com`,
  `*.googleapis.com`, `api.hetzner.cloud`. Any other address is refused before connecting; redirects
  are not followed; answers are capped in size and time.
- **Omnia never needs to be reachable from the Internet.** It only makes outgoing calls.
- **The keys** are encrypted before they are stored (the same sealed storage as the other secrets of
  Omnia), are never returned by any route (the page only learns that a key is set), and never appear
  in a log, an error text or the action log. Errors from a provider are reduced to a fixed reason
  (key refused, missing permission, network, rate limited, unreadable answer, address not allowed,
  invalid data); the provider's own text is never shown or stored.
- **In the browser** the key fields are masked text fields that browsers do not offer to save, and
  they are never filled in again after saving.
- **Every name, tag and description** read from a cloud API can be chosen by whoever controls that
  account, so the page escapes all of it before showing it.
- **Every change** to the cloud accounts in Omnia (add, edit, delete, check now) is written to the
  action log with ids only, never with the key.

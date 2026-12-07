# Security response

How the Omnia project handles a vulnerability, from the first report to the fixed version running at
the users' sites. Omnia is a community project: the times below are targets the maintainers work to,
not a contract.

Related: `SECURITY.md` (how to report, in the repository root), `docs/RELEASING.md` (how a release is
built and signed), `docs/UPDATES.md` (how installations receive it).

## 1. Reporting

- Report **privately**, never in a public issue, pull request or discussion: use GitHub's private
  vulnerability reporting on the Omnia repository ("Security" tab → "Report a vulnerability"), or
  write to `security@<to be set at release>`, as described in `SECURITY.md`. The address is a
  placeholder until the first public release; it is also published in `/.well-known/security.txt`
  of every installation (`frontend/.well-known/security.txt`, RFC 9116), whose `Expires` date is
  renewed before each release.
- Include the Omnia version (Settings → Updates shows it), the system (Linux, Windows, Docker…), how
  to reproduce the problem and the impact you expect. A proof of concept helps; please do not test on
  installations that are not yours.
- Reporters are credited in the advisory unless they ask not to be.

## 2. Who does what

| Role | Who | Does |
|---|---|---|
| Reporter | Anyone | Reports privately, answers questions, keeps the details private until the advisory is published |
| Maintainer | The project maintainer(s) with access to the release key | Confirms the report, rates it, writes or reviews the fix, builds and signs the release, publishes the advisory |
| Contributors | People invited to the private advisory | Help to reproduce and fix, only inside the private advisory and its private fork |
| Administrators of each installation | The users | Install the security release (Settings → Updates) or follow the manual steps for their setup |

Only the maintainer holds the release signing key (see `docs/RELEASING.md`); nobody else can publish a
version that installations accept.

## 3. Timelines (targets)

The four steps of every report: **acknowledge**, **assess**, **fix**, **disclose**. The clock starts
when the report arrives.

| Step | What happens | Target |
|---|---|---|
| Acknowledge | The reporter gets a first answer: the report arrived and is being looked at | 3 working days |
| Assess | Reproduced, confirmed or rejected with the reason, severity rated (CVSS 3.1 or 4.0); the reporter is told the result and the planned fix date | 7 days |
| Fix — **critical** (remote code execution, login bypass, data of other users) | Signed security release published | 7 days after the assessment |
| Fix — **high** | Signed security release published | 30 days |
| Fix — **medium** and **low** | In the next planned release | at most 90 days |
| Disclose | Public GitHub security advisory (with a CVE when it applies), reporter credited | together with the fixed release; at most 90 days after the report unless reporter and maintainer agree otherwise |

If a target cannot be met, the reporter is told why and given a new date. A rejected report is
answered with the reason; the reporter is free to publish it.

When a problem is already being exploited, the fix is released as soon as it is ready, even
outside these steps, and the advisory may at first hold only what administrators need to protect
themselves.

## 4. The security release

1. The fix is prepared in a private fork of the GitHub security advisory and reviewed there.
2. The release is built and signed with `backend/tools/release/make_release.sh <version> --security`
   (`docs/RELEASING.md`). The flag sets `"security": true` in the signed release description.
3. The release notes (in Italian, German, English, French and Spanish) say in plain words what was
   wrong, who is affected and what to do, without the details needed to attack an installation that
   has not been updated yet.
4. The release is published on GitHub. Installations that check for updates then show it at the top
   of Settings → Updates with a red **Security update** notice, raise one notification in Omnia, and
   show a red badge in the top bar for administrators. Installing still needs an administrator's click:
   Omnia never installs a version on its own.
5. The GitHub security advisory is published at the same time (with a CVE when it applies) and links
   to the release. The reporter is credited.

Installations that cannot replace themselves (Docker, Windows service, system packages, read-only
program files) see the same notice with the manual steps for their setup (`docs/UPDATES.md`).

## 5. Supported versions

Security fixes are made for the **latest** release and the **previous** one. For the previous release
the fix is published as a patch version of it (for example `1.4.3` next to `1.5.1`) when the change can
be carried over safely; otherwise the advisory says to update to the latest release. Older versions
receive no fixes: update them.

Until the first stable release (version `0.x`), only the latest release receives fixes.

## 6. Malware rules

A wrong rule in the monthly rules package (a false alarm on a common file, a rule that slows the
scanner down) is not a vulnerability of Omnia, but it is handled the same way when it hurts users: a
corrected package is published as soon as possible. A package whose rules do not compile is refused by
every installation, and administrators can switch off automatic rule updates on the Updates page.

## 7. If the release key is compromised

If the private release key may have been copied or lost (`docs/RELEASING.md`, "The release key"):

1. Stop publishing with it and open a security advisory at once, telling administrators to install
   nothing new until the next step is done.
2. Take the **reserve key** from its offline copy. Every installation already trusts it
   (`RELEASE_RESERVE_PUBLIC_KEY_B64` in `backend/src/updates/signing.rs`), so a release signed with it
   installs normally. Publish, as fast as possible, a release signed with the reserve key whose
   `signing.rs` no longer contains the old key: the reserve key becomes the release key and a new
   reserve key (`backend/tools/release_keys.sh`) takes the reserve slot. Its checksums are also
   published in the advisory so administrators can compare them by hand before installing.
3. From then on only the new keys are used; the old one is destroyed on every copy.

If the reserve slot is still empty (no reserve key generated yet), step 2 instead needs a new key and
a new program version that every administrator installs by hand, checking the published checksums.
That is why the reserve key must be in the program before the first public release.

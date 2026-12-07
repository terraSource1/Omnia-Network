# Antivirus exclusion for the Omnia folder

Omnia's malware engine ships YARA rules as plain text under `backend/rules/yara/` (ReversingLabs,
Malpedia, Omnia's own) and keeps lists of malware SHA-256 hashes under `data/feeds/`. These files
describe malware: the rule files contain byte sequences and strings taken from malware families
(and the EICAR test string). They are never executed and contain no malware sample, but an
antivirus on the server can still flag them and quarantine or delete them, which silently
switches the malware engine off.

**Exclude the Omnia installation folder from the antivirus scans of the server** (on-access and
scheduled), at least:

- `backend/rules/yara/` (rule files),
- `data/feeds/` (hash lists),
- in a Docker install, the volume mounted as `data/`.

Examples (adapt the path to the installation):

- Microsoft Defender: Windows Security > Virus & threat protection > Manage settings >
  Exclusions > Add an exclusion > Folder, or
  `Add-MpPreference -ExclusionPath "C:\Omnia-Network"` in an administrator PowerShell.
- ClamAV `clamd`: `ExcludePath ^/opt/Omnia-Network/` in `clamd.conf`
  (and `--exclude-dir` for `clamscan`).
- Other products: a folder (path) exclusion in the product's policy.

Check after an update: the scanner view's malware engine card shows the number of YARA rules in
use; a number far below the shipped total means files were removed by an antivirus.

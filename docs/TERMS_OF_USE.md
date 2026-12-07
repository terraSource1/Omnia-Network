# Terms of use

Omnia is community open-source software, published under the GNU Affero General Public License,
version 3 only (`AGPL-3.0-only`, see `LICENSE`). Copyright (C) 2026 Salvatore Lombardo (TerraSource).
Nothing is sold: every installation has every feature. These terms explain what using Omnia means;
where they and the licence differ, the licence prevails. General guidance, not legal advice.

## 1. Lawful use of scans

**Use Omnia only on networks and devices you are authorised to scan.**

Omnia's network scanner, Omnia Scan, SNMP discovery, the SSH and WinRM inventory and the agents
probe and read the devices they reach. Scanning networks or devices without the owner's permission
can be a criminal offence. Before the first scan of an installation Omnia asks to confirm this
sentence, and records who confirmed it and when. You are responsible for every scan your
installation runs, including the ones scheduled in the calendar.

## 2. Omnia is not a medical device

**Omnia is not a medical device** under Regulation (EU) 2017/745 (MDR) or any other medical device
law. It inventories and watches the network side of devices, including biomedical ones; it does not
diagnose, treat, monitor patients or support clinical decisions, and it must not be relied on for
patient safety. Keep the manufacturers' instructions and your clinical procedures in charge.

## 3. Personal data

Omnia runs on your own machine and sends no personal data to its authors. The organisation that runs
Omnia is the controller of the personal data it stores (users, logins, audit trail, agents'
inventory). `docs/PRIVACY_BY_DESIGN.md` lists that data, where it stays and for how long; Settings →
Privacy sets the retention and exports or erases one person's data.

Endpoint and server agents collect data about the people who use the machines. Install them only
where the local labour law allows it (Italy: art. 4 of the Statuto dei lavoratori; Germany: the
works council, §87 BetrVG) and inform the people concerned. Omnia asks an Admin to confirm this
before showing the install command.

If TerraSource gives you support with access to your data, sign a data-processing agreement first
(template: `docs/legal/DPA_TEMPLATE.md`).

## 4. No warranty

Omnia is provided **without any warranty**, to the extent permitted by applicable law: "as is",
without warranty of any kind, either expressed or implied, including the implied warranties of
merchantability and fitness for a particular purpose. The entire risk as to the quality and
performance of the program is with you (AGPL-3.0 sections 15 and 16). Security tools reduce risk;
they do not remove it. Keep backups and test restores.

## 5. Source code

If you modify Omnia and let users interact with it over a network, offer them the source code of
your version (AGPL-3.0 section 13). The About page of every installation links to the source.

## 6. Names and logos

"Omnia" and "TerraSource" are names of the project and of its author; the trademark policy is in
`TRADEMARKS.md`. Names of device vendors are used only to describe the devices Omnia finds; Omnia is
not affiliated with or endorsed by them.

## 7. Contributions

Contributions are accepted under the Contributor License Agreement (`docs/legal/CLA.md`), signed
with CLA Assistant (cla-assistant.io). **Privacy notice for contributors:** CLA Assistant stores
your GitHub user name, your e-mail address and the time you signed, to prove the licence of each
contribution; Salvatore Lombardo (TerraSource) can export that list. The data is kept as long as
your contributions are part of Omnia.

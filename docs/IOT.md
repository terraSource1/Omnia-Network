# Omnia IoT: smart devices on the company network

Smart fridges, coffee machines, TVs, cameras, smart plugs, voice assistants and VoIP phones sit on
the same network as the office PCs, rarely get updates and are a favourite target of botnets (Mirai
and its many copies). Omnia IoT does three things with them:

1. **Recognises** them: it asks each device what it is, with light, read-only questions on the local
   network, and turns the answers into a category, vendor, model, firmware version and a confidence.
2. **Protects** them: recognised devices go through the vulnerability lists (session 8), risky open
   services and botnet-like behaviour raise an alert, and a smart device outside the networks set
   aside for smart devices raises an alert as well.
3. **Advises**: when a known vulnerability touches a device the company has (smart device, PC or
   network device), Omnia sends one message per device and vulnerability saying what to do.

**Omnia sees, warns and proposes.** It does not update firmware, it never logs in to a device, and it
blocks a device only where the network lets it and only at the level the Admin chose in the Autopilot.

Code: `backend/src/iot/` (probes in `probe/`, rules in `rules.rs` and `classify.rs`, threats in
`policy.rs` and `behaviour.rs`, advice in `advice.rs` and `advice_job.rs`, routes in `routes.rs` and
`routes_advice.rs`), `backend/src/vuln/identify_device.rs` and `identify_hardware.rs`.
UI: Inventario hardware > "Smart devices (IoT)" (`frontend/js/views/iot_*.js`, `frontend/css/iot.css`)
and the "Vulnerabilities" view (asset kind `iot`, a PC's hardware items).

## What is probed, and why it is safe

The probes run after every LAN scan for the hosts that answered, and once a day for the devices
already known. Each probe only **reads** what the device already publishes to anyone on the network.

| Probe | What Omnia sends | What it reads |
|---|---|---|
| SSDP / UPnP | one `M-SEARCH ssdp:all` to 239.255.255.250:1900, answers collected for 3 s; then a `GET` of the device's own description file | `SERVER`, `ST`/`USN`, `LOCATION`; from the description: `manufacturer`, `modelName`, `modelNumber`, `modelDescription`, `deviceType`, `friendlyName`, firmware (`softwareVersion`, `firmwareVersion`); the serial number only as a hash |
| mDNS / DNS-SD | one query for `_services._dns-sd._udp.local` and a fixed list of service types (`_googlecast`, `_airplay`, `_hap`, `_matter`, `_ipp`, `_hue`, `_shelly`, `_sonos`, ...) on UDP 5353 | PTR/SRV records and the TXT keys `md`, `model`, `fn`, `manufacturer`, `ty`, `fv`, `rpVr` |
| HTTP / TLS | `GET /` on ports 80, 8080 and 443 | the `Server` header, the page `<title>`, the certificate subject (CN, O) and issuer (O), read without trusting the certificate |
| Ports | a TCP connect (1 s) to 23, 2323, 554, 1883, 8883, 5000, 7547, 8008, 8009, 49152, 9100, 80, 443, 8080 | open or not, nothing else is sent |

Why this cannot harm the devices or the network:

- **Read-only.** No probe changes a setting, sends a command or writes anything to a device.
- **No logins, ever.** Omnia never tries a password, not even the factory default one: trying default
  passwords is an attack, and many devices lock up or log an intrusion when it happens. Omnia only
  *advises* to change a default password.
- **LAN only.** Only private addresses (RFC 1918 and IPv6 ULA) of the scanned subnets are probed. The
  UPnP description is fetched only when its `LOCATION` points at the same private IP that answered;
  redirects are not followed; XML with a DTD is refused.
- **Small and capped.** Every answer is cut (UPnP description 64 KB, HTTP head 16 KB) and time-limited;
  at most 8 hosts are probed at once and the whole run is capped at 60 s per /24 network. No listener
  is left open.
- **Device answers are attacker data.** A device chooses its own name, title, banner and certificate.
  Omnia stores every value capped (at most 64 values per device, 512 characters each) and cleaned of
  control and direction-changing characters, shows it escaped, and never lets it decide an action by
  itself.

Switches: the setting "Recognise smart devices after each network scan" (Admin, on by default) and the
environment variable `OMNIA_IOT_PROBES=off`, which switches the probes off for the whole server.
"Recognise now" (Admin) starts a run at once.

## Categories

Each device gets one category from fixed rules (no AI). Strong clues, such as the UPnP model or an
mDNS service, count much more than weak ones, such as the vendor of the network card (OUI) or the
host name. The confidence (0 to 100) is the sum of the clues found, and the detail lists every clue
used.

| Category | Meaning | Counted as IoT |
|---|---|---|
| `smart_appliance` | fridge, oven, washing machine, coffee machine, air conditioner, robot vacuum | yes |
| `camera` | IP camera, video recorder, doorbell with camera | yes |
| `tv_media` | smart TV, Chromecast, Apple TV, media player | yes |
| `speaker` | smart speaker, voice assistant, Sonos | yes |
| `smart_plug_light` | smart plug, switch, bulb, light strip | yes |
| `hub` | smart home hub or bridge (Hue, Home Assistant, Zigbee gateway) | yes |
| `voip` | desk VoIP phone, DECT base, IP PBX | yes |
| `access_control` | badge reader, access controller, door intercom, time clock | yes |
| `av_conference` | conference system, projector or display, AV controller | yes |
| `printer` | printer, multifunction | no |
| `router_ap` | router, access point, Wi-Fi extender | no |
| `nas` | network storage | no |
| `game_console` | PlayStation, Xbox, Nintendo | no |
| `computer` | PC, laptop, server | no |
| `phone_tablet` | phone, tablet | no |
| `medical` | medical device: patient monitor, infusion pump, ventilator, imaging, lab analyser, dialysis… | no |
| `industrial` | industrial device (OT): PLC, drive, operator panel, robot, CNC, vision system, industrial switch or gateway, energy meter | no |
| `logistics` | warehouse device: handheld terminal, barcode or ring scanner, forklift terminal, RFID reader, scale, AGV | no |
| `unknown` | not enough clues | no |

The classification never overwrites the type of a device already registered in the hardware
inventory: it only suggests the type of new devices proposed for triage.

### Medical devices

**Omnia is not a medical device.** It does not diagnose, monitor or treat patients, and it does not
replace the checks, maintenance or alarms required by the manufacturers of medical equipment or by
law. It keeps an inventory of the equipment and watches the network around it; the biomedical
inventory, the hospital structure and its wizard say so on screen. Vendor names are used only to
describe devices (`TRADEMARKS.md`).

Medical devices rarely answer a probe, and no probe is sent inside the medical networks, so the
rules for them work on what Omnia already has:

- the maker of the network card (OUI) of a company that builds only medical devices (GE HealthCare,
  Philips Healthcare, Dräger, Mindray, Siemens Healthineers, B. Braun, Fresenius, Baxter…) is enough
  for the category `medical`, with a low confidence (at most 25). A device of the last LAN scan
  gets its row this way even without any probe answer;
- a host name (`INTELLIVUE-12`, `INFUSOMAT-03`, `CT-02`, `PACS-SRV`…) adds a little and tells the
  kind of device, but never makes a device medical by itself;
- what a device says about itself (web page title, certificate, a DICOM service announced over
  mDNS) counts as for every other category;
- serial-to-network converters (Lantronix, Moxa, Digi, Silex) are named, but not called medical:
  the same boxes work in factories and offices.

DICOM and HL7 ports are not read: the classifier only sees the ports of its own probe, and no new
probe was added. All of this is a label. A medical device is never counted as IoT, so it gets no
IoT alert, no botnet watch and no "isolate it" advice. For a medical device already registered in
the inventory, the detail offers "Add biomedical card", prefilled with vendor, model and firmware;
nothing is created until a person saves the card. The firmware is rarely known from the network, so
vulnerability warnings stay "probably — check the version" until the version is entered in the card.

### Factories, warehouses and offices (session 19e)

The same scheme as for medical devices, for the other three sectors. The rules know the makers
common in Italy, the DACH countries, France and Spain:

- industrial: Siemens, Rockwell/Allen-Bradley, Schneider Electric, ABB, Omron, Beckhoff, Phoenix
  Contact, WAGO, B&R, Pilz, SICK, Festo, Bosch Rexroth, Lenze, SEW-Eurodrive, KUKA, FANUC, Yaskawa,
  Hirschmann/Belden, HMS (Anybus, eWON), Weidmüller, Turck, ifm, Keyence, Cognex, Circutor, Fagor
  Automation, Yokogawa and others, plus product families (SIMATIC, SINAMICS, ControlLogix,
  PanelView, Modicon, Altivar, MELSEC, TwinCAT, PLCnext, mGuard, MGate…);
- logistics: Zebra, Honeywell/Intermec, Datalogic, SATO, TSC, Bixolon, cab, Jungheinrich, Still,
  Linde MH, Toyota MH, Mettler-Toledo, Bizerba, Impinj, Kathrein, Feig, Advantech/DLoG;
- office: Yealink, Poly, Cisco, Snom, Grandstream, Gigaset, Auerswald, AVM, Alcatel-Lucent
  Enterprise, Mitel, Ubiquiti, Aruba, Ruckus, TP-Link Omada, Synology, QNAP, HID, Axis, Paxton,
  Urmet, Comelit, BTicino, Fermax, 2N, Epson, Barco, Logitech, Crestron, HP, Canon, Ricoh,
  Kyocera, Lexmark, Brother, Olivetti, Sagemcom.

The rules of the medical devices apply: weak clues (network card maker, host name) never add more
than 25; a maker whose name is also a word or a surname counts only in its company form (SICK AG,
Pilz GmbH, Still GmbH, Linde Material Handling, Toyota Material Handling, Zebra Technologies, HID
Global, Axis Communications, Aruba Networks); a maker inside a longer maker name is dropped
(Siemens in "Siemens Healthineers" or "Siemens Hausgeräte"); a maker of many things (Mitsubishi
Electric, Legrand, Honeywell, Advantech, Cisco, Logitech, HP) is named but gives no category. Bare
abbreviations that mean other things on an office network ("PLC" is also a powerline adapter in
Italy) count only in a host name (`PLC-L3`, `HMI_PRESSA2`, `SPS-01`), as weak clues. The maker of
the network card of a company that builds only industrial automation is enough for `industrial`
with a low confidence, as for medical devices, because no probe is sent inside industrial networks.

The SNMP identity of a device an Admin monitors (sysDescr, and sysObjectID for the makers whose
enterprise numbers are certain) counts as what the device says about itself. It is read from the
SNMP monitoring, not by a new probe.

Each recognised device may get a **kind**: the key of its device type in the sector catalogues
(`plc`, `drive`, `hmi_panel`, `handheld_terminal`, `label_printer`, `door_intercom`…). After a scan,
the scan results, the unregistered devices and the triage proposals show the suggested device type
and a department that exists and whose area fits. Nothing is assigned by itself: the suggestion
opens the "New hardware" window (see [Sorting new hardware into its area](#sorting-new-hardware-into-its-area)).

Why `industrial` and `logistics` are not IoT: a PLC, a drive or a robot controller must never get
the "isolate it" advice or an automatic action, because isolating or restarting it can stop a
production line; the same holds for forklift terminals, scanners and AGVs in a warehouse. They get
the label, the suggestion and the vulnerability checks, never the IoT alerts or the botnet watch.
Badge readers, door intercoms, conference systems and projectors are smart gadgets on the office
network: they are IoT, like a camera.

An industrial device inside an industrial network is **proposed** for the OT inventory, never added
by itself: an Admin adds it from the device detail ("Add to the OT inventory").

The form for a new device ("Recognise") no longer opens ports: it answers what the classifier
already knows about the address, with its confidence and the clues it used, or "not recognised".
The old fixed table (port 502 = "PLC Siemens", 98%) is gone: an open port says little about a
device, and the percentages were invented.

The section lists by default the smart, medical, industrial and warehouse devices and every device with an open
service or a known vulnerability, the ones with a vulnerability already exploited in real attacks
(CISA KEV) first;
"Show every recognised device" lists the others too.

## Sorting new hardware into its area

A device the scan finds that Omnia does not know yet is **new hardware**: it is not in the hardware
inventory, not in the exceptions and not sorted before. One window, **"New hardware"**, answers the
two questions about it: *what is it* and *where does it go*. It opens from every place that shows
new hardware:

- the live banner "New Hardware Detected on Network (To Register)" of the fleet views ("Register as Device"),
  which also shows the proposed category and area when the scan has them;
- the IT assets scanner ("Register") and the LAN scanner results ("Register");
- the "Unregistered devices detected on the network" panel of the LAN scanner ("Add") and its device
  inspector ("Register in Software");
- the 🏥 button of the scanner rows, which opens the window with **Biomedical** already chosen;
- the suggestion chip (💡) next to a recognised device;
- "➕ New Hardware Device" of the hardware inventory (and "New" in the menu of the IT views), for a
  device typed by hand (MAC address, IP address, name; nothing is filled in).

What the window shows:

1. **What Omnia thinks it is**: category, vendor, confidence and the clues it used, in plain words
   (for example "port 554 RTSP + vendor Hikvision → camera"). A device typed by hand has no proposal.
2. **The proposed area**, already selected, among seven: IT inventory / fleet, IoT, OT / PLC,
   Biomedical, Printer, SNMP device, Exception. One click on "Confirm" accepts it; any other area
   can be chosen instead.
3. **The form of the chosen area**: name, type (one list of types for all areas, in the user's
   language) and, for IT, Biomedical and Printer, the department and room.

What happens after "Confirm":

| Area | Result |
|---|---|
| IT inventory / fleet | registered in the hardware inventory with type, department and room |
| IoT | stays in the smart devices with the category the user confirmed |
| OT / PLC | added to the OT inventory |
| Biomedical | registered with department and room, then the biomedical card opens |
| Printer | registered in the hardware inventory with a printer type |
| SNMP device | the SNMP form opens with address and name filled in; the user types the SNMP credentials there (sorting never guesses or stores them) |
| Exception | ignored from then on, as with "Ignore" |

- **The user's choice stays.** A category confirmed by hand for a smart device is never overwritten
  by the classifier at the next scan; it can be reset to the automatic verdict.
- **A sorted device is no longer new**, whatever the area (IoT, OT and SNMP included): it leaves the
  banner and the unregistered devices list, and the list that opened the window refreshes. A row of
  a stored scan result shows where the device went ("Sorted: IoT") until the next scan.
- When the server refuses (area or type not valid, device already registered, device no longer
  known, MAC or IP address not valid, a category that is never IoT, database error, no access to the
  area), the window says why in the user's language and keeps what was typed.
- Every value a scanned device sends (name, vendor, category, clues) is shown as text, never as
  markup: a device cannot change the page by giving itself a strange name.

Code: `frontend/js/views/hardware_triage_modal.js` and `hardware_triage_api.js` (the window);
routes `GET /api/hardware/new`, `GET /api/hardware/types`, `POST /api/hardware/new/:mac/assign` and
`PUT /api/iot/devices/:mac/category`.

## Alerts

| Alert | Severity | When |
|---|---|---|
| Smart device with a risky service open (`IOT_EXPOSED_SERVICE`) | medium | a smart device answers on Telnet (23/2323) or TR-069 (7547), or a device that is not a router answers on UPnP |
| Smart device in the office network (`IOT_IN_OFFICE_NETWORK`) | low | a smart device is outside the networks marked for smart devices (rule off while that list is empty) |
| Smart device behaving like part of a botnet (`IOT_BOTNET_BEHAVIOUR`) | high | a smart device contacts more than 50 different external addresses in an hour, or scans more than 10 internal hosts or ports; Omnia also proposes a quarantine through the Autopilot (`device_quarantine`), applied only at the level the Admin set there |

Each alert is raised once per device and kind, and again after 7 days if the problem is still there.

## Marking the networks for smart devices

A common, simple protection is to keep smart devices on their own network (guest Wi-Fi or a dedicated
VLAN), away from the office PCs. To tell Omnia which networks those are:

1. Open Inventario hardware, scroll to "Smart devices (IoT)" and open "Smart device settings (Admin)".
2. Under "Networks for smart devices", write one network per line in CIDR form, for example
   `192.168.50.0/24` or `fd00:50::/64`.
3. Save. Omnia checks the format before sending and the server checks it again.

From then on, a smart device found outside those networks raises "Smart device in the office network".
Leave the list empty to switch this rule off.

## Advice per device

After each vulnerability check, Omnia looks for findings it has not yet advised about and sends one
message per device and vulnerability, on the channels already set up (e-mail report recipients,
Telegram, webhook):

- what the device is (category, and the name when the channel allows it, see below), the vulnerability,
  its severity and whether it is already exploited (KEV);
- what to do, from fixed rules: update to the fixed version when it is known; check the version when
  only the product is known ("probably — check the version"); move a smart device to a separate
  network; switch off exposed services (with the ports seen); make sure the factory password was
  changed; for an exploited vulnerability, the official CISA "required action"; otherwise keep watching;
- a link to the device in Omnia.

Settings (Admin, same panel): when to send (off, right away, once a day) and the minimum severity
(critical, high or medium; already exploited vulnerabilities are always sent). Each message is sent
once; a failed delivery is logged and not retried. The advice log (Admin) shows what was sent and what
is waiting.

### Privacy rule

**Nothing about the company leaves by default.**

- E-mail goes only to the company's own report recipients and may name the devices.
- Telegram and webhook messages carry **no device names, IP or MAC addresses** by default: only the
  category, the vulnerability, the severity, what to do and "open Omnia".
- An Admin can turn on "full details" for one outside channel. Omnia shows a warning and asks for
  confirmation, because those details are then stored by the outside service
  (setting `iot_advice_full_details_<channel>`).

## PC hardware

The Omnia agent also reports the BIOS (vendor, version, date) and the motherboard (vendor, model);
they appear in the PC's inventory. The processor, the BIOS and the motherboard go through the same
vulnerability lists and are listed apart in the PC's vulnerability detail. These findings are usually
"probable": the exact firmware or microcode revision is rarely readable, and updates come from the PC
or motherboard manufacturer.

## Limits

- **Many appliances have no catalogued vulnerability.** For a fridge or a smart plug the official lists
  are often empty: "no vulnerability found" does not mean "safe". For these devices, open services and
  behaviour on the network are the only signal.
- **Probable, not certain.** When the product is known but the firmware version is not, Omnia writes
  "probably — check the version", never "you are vulnerable".
- **A device can lie.** Names, titles and certificates are chosen by the device; a hostile device can
  pretend to be something else. The category is a well-founded guess, shown with its confidence and
  its clues.
- **No updates, no logins.** Omnia does not update firmware and never tries passwords; it tells you
  what to do.
- **Blocking needs the network's help.** A quarantine works only where Omnia can act on the network
  (supported switches or firewall); otherwise the alert and the advice are what Omnia can give.

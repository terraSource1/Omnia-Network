// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Vendor, threat-intel, MITRE ATT&CK and vertical-preset tables. They were first generated from
// the Python backend (now removed) and are now maintained by hand in Rust.

/// MAC prefix ("AA:BB:CC") -> vendor label (`KNOWN_VENDORS`): real manufacturers' prefixes only;
/// any other MAC is looked up in the offline IEEE registry.
pub const KNOWN_VENDORS: &[(&str, &str)] = &[
    ("00:07:4D", "Zebra Technologies (Stampante)"),
    ("00:15:70", "Zebra Technologies (Stampante/Mobile)"),
    ("AC:3F:A4", "Zebra Technologies (Stampante)"),
    ("00:19:FB", "Zebra Technologies (Stampante)"),
    ("00:23:68", "Zebra Technologies (Stampante)"),
    ("00:05:9A", "Zebra Technologies (Stampante)"),
    ("40:5D:82", "Zebra Technologies (Stampante)"),
    ("74:F0:7D", "Zebra Technologies (Stampante)"),
    ("84:24:8D", "Zebra Technologies (Stampante/Mobile)"),
    ("00:04:15", "SATO Corporation (Stampante)"),
    ("00:21:88", "SATO Corporation (Stampante)"),
    ("00:08:4F", "Citizen Systems (Stampante)"),
    ("00:16:32", "Citizen Systems (Stampante)"),
    ("00:1B:35", "TSC Auto ID (Stampante)"),
    ("00:1F:B5", "TSC Auto ID (Stampante)"),
    ("00:09:A8", "Intermec Technologies (Stampante/Scanner)"),
    ("00:0C:6E", "Intermec Technologies (Stampante)"),
    ("00:10:40", "Intermec Technologies (Stampante)"),
    ("00:80:77", "Brother Industries (Stampante)"),
    ("00:1B:A9", "Brother Industries (Stampante)"),
    ("30:05:5C", "Brother Industries (Stampante)"),
    ("00:22:58", "Brother Industries (Stampante)"),
    ("00:00:48", "Epson / Seiko (Stampante)"),
    ("00:26:AB", "Epson / Seiko (Stampante)"),
    ("00:18:FE", "HP Inc. / LaserJet (Stampante)"),
    ("00:1F:29", "HP Inc. / LaserJet (Stampante)"),
    ("00:25:B3", "HP Inc. / LaserJet (Stampante)"),
    ("3C:D9:2B", "HP Enterprise / LaserJet (Stampante)"),
    ("00:0D:65", "Datalogic Scanning (Terminale)"),
    ("00:04:A6", "Datalogic Automation (Terminale)"),
    ("00:10:9B", "Honeywell Scanning & Mobility (Terminale)"),
    ("00:1D:A9", "Honeywell Sensing (Terminale)"),
    ("00:26:37", "Honeywell Mobile (Terminale)"),
    ("00:A0:F8", "Symbol Technologies (Zebra Mobile)"),
    ("00:04:BD", "Motorola Solutions (Zebra Mobile)"),
    ("00:14:6C", "Zebra Rugged Mobile (Terminale)"),
    ("00:1A:79", "Hand Held Products (Honeywell Terminale)"),
    ("00:0B:AB", "Advantech Industrial (Terminale/PC)"),
    ("00:D0:C9", "Advantech Industrial (Terminale/PC)"),
    ("74:FE:48", "Advantech Industrial (Terminale/PC)"),
    ("00:0E:8C", "Siemens Industry / HMI (Terminale)"),
    ("00:1B:1B", "Siemens Industry / HMI (Terminale)"),
    ("00:1C:06", "Siemens Industry / PLC (Terminale)"),
    ("B8:27:EB", "Raspberry Pi Foundation"),
    ("DC:A6:32", "Raspberry Pi Foundation"),
    ("E4:5F:01", "Raspberry Pi Foundation"),
    ("28:CD:C1", "Raspberry Pi Foundation"),
    ("24:6F:28", "Espressif IoT Terminal"),
    ("30:AE:A4", "Espressif IoT Terminal"),
    ("00:03:7F", "Atheros / Qualcomm AP"),
    ("00:1A:E8", "Cisco Systems (Access Point)"),
    ("00:27:0D", "Cisco Systems (Access Point)"),
    ("00:1B:D4", "Cisco Systems (Access Point)"),
    ("00:21:55", "Cisco Systems (Access Point)"),
    ("00:24:97", "Cisco Systems (Access Point)"),
    ("E0:5F:B9", "Cisco Meraki (Access Point)"),
    ("00:27:22", "Ubiquiti Networks (Access Point)"),
    ("04:18:D6", "Ubiquiti Networks (Access Point)"),
    ("24:A4:3C", "Ubiquiti UniFi (Access Point)"),
    ("68:72:51", "Ubiquiti UniFi (Access Point)"),
    ("74:83:C2", "Ubiquiti UniFi (Access Point)"),
    ("78:8A:20", "Ubiquiti UniFi (Access Point)"),
    ("80:2A:A8", "Ubiquiti UniFi (Access Point)"),
    ("B4:FB:E4", "Ubiquiti UniFi (Access Point)"),
    ("DC:9F:DB", "Ubiquiti UniFi (Access Point)"),
    ("E0:63:DA", "Ubiquiti UniFi (Access Point)"),
    ("F0:9F:C2", "Ubiquiti UniFi (Access Point)"),
    ("00:0B:86", "Aruba Networks / HPE (Access Point)"),
    ("00:1A:1E", "Aruba Networks / HPE (Access Point)"),
    ("24:DE:C6", "Aruba Networks / HPE (Access Point)"),
    ("9C:1C:12", "Aruba Networks / HPE (Access Point)"),
    ("D8:C7:C8", "Aruba Networks / HPE (Access Point)"),
    ("00:0C:42", "MikroTik RouterBoard (Access Point)"),
    ("48:8F:5A", "MikroTik RouterBoard (Access Point)"),
    ("64:D1:54", "MikroTik RouterBoard (Access Point)"),
    ("B8:69:F4", "MikroTik RouterBoard (Access Point)"),
    ("C4:AD:34", "MikroTik RouterBoard (Access Point)"),
    ("E8:65:49", "TP-Link Technologies (Access Point)"),
    ("50:C7:BF", "TP-Link Technologies (Access Point)"),
    ("14:CC:20", "TP-Link Technologies (Access Point)"),
    ("54:AF:97", "TP-Link Technologies (Access Point)"),
    ("98:DA:C4", "TP-Link Technologies (Access Point)"),
    ("00:09:0F", "Fortinet Technologies (Gateway/AP)"),
    ("70:4C:A5", "Fortinet Technologies (Gateway/AP)"),
    ("00:13:92", "Ruckus Wireless (Access Point)"),
    ("00:1D:2E", "Ruckus Wireless (Access Point)"),
    ("00:24:82", "Ruckus Wireless (Access Point)"),
    ("00:1A:A0", "Dell Inc. (PC Industriale)"),
    ("00:14:22", "Dell Inc. (PC Industriale)"),
    ("18:66:DA", "Dell Inc. (PC Industriale)"),
    ("B8:2A:72", "Dell Inc. (PC Industriale)"),
    ("00:16:D3", "Lenovo ThinkCentre (PC Industriale)"),
    ("54:EE:75", "Lenovo ThinkCentre (PC Industriale)"),
    ("6C:4B:90", "Lenovo ThinkCentre (PC Industriale)"),
    ("00:1E:67", "Intel Corporation"),
    ("00:0C:29", "VMware Virtual Device"),
    ("00:50:56", "VMware Virtual Device"),
    ("F0:18:98", "Apple Device / Terminal"),
];

/// (CIDR, feed, threat, severity) (`CURATED_IOC_FEEDS`).
pub const IOC_NETWORKS: &[(&str, &str, &str, &str)] = &[
    ("45.146.164.0/24", "FireHOL / Bulletproof Hosting-Cluster", "Automatisierter Port-Scan / Brute-Force", "HIGH"),
    ("45.154.255.0/24", "AlienVault OTX / C2-Infrastruktur", "C2-Schadsoftware-Server", "CRITICAL"),
    ("89.248.165.0/24", "Recaps / Mirai Botnet Spreader", "IoT-Botnet-Verbreitungssonde", "CRITICAL"),
    ("185.220.101.0/24", "Tor Project / Exit Node Cluster", "Anonymisierter Scanner / Tor-Exit-Knoten", "MEDIUM"),
    ("185.220.102.0/24", "Tor Project / Exit Node Cluster", "Anonymisierter Scanner / Tor-Exit-Knoten", "MEDIUM"),
    ("194.26.29.0/24", "AbuseIPDB / Rapid Port Scan Network", "Aggressiver Schwachstellen-Scanner", "HIGH"),
    ("198.235.24.0/24", "Shadowserver / Internet Scanner", "Internetweite Reconnaissance-Sonde", "LOW"),
    ("79.124.62.0/24", "Spamhaus DROP / Hijacked Network", "Kompromittiertes autonomes System (Spamhaus DROP)", "CRITICAL"),
    ("91.240.118.0/24", "AlienVault OTX / CobaltStrike Stagers", "CobaltStrike C2 Staging Server", "CRITICAL"),
    ("193.142.146.0/24", "FireHOL Level 1 / Darknet Relays", "Exploit-Auslieferung & Darknet-Relay", "HIGH"),
    ("194.38.20.0/24", "AbuseIPDB / SSH Brute-Forcers", "SSH-Zugangsdaten-Brute-Force", "HIGH"),
    ("92.118.160.0/24", "FireHOL / Mass Automated Exploiters", "Automatisierte Web-Exploit-Sonde", "HIGH"),
];

/// (IP, feed, threat, severity) (`CURATED_MALICIOUS_IPS`).
pub const MALICIOUS_IPS: &[(&str, &str, &str, &str)] = &[
    ("185.180.143.1", "AlienVault OTX", "Log4j / Spring4Shell Exploit-Sonde", "CRITICAL"),
    ("194.165.16.42", "AbuseIPDB", "Zebra / Raw Port 9100 Harvester", "HIGH"),
    ("45.33.32.156", "Community CTI", "Automatisierter Schwachstellen-Scanner", "MEDIUM"),
    ("185.156.73.54", "FireHOL L1", "Bekannter Ransomware C2-Proxy", "CRITICAL"),
    ("193.32.162.189", "Emerging Threats", "Mirai Scanner / Telnet Brute-Force", "HIGH"),
];

/// threat_type -> (ATT&CK technique ID, tactic) (`ATTACK_TECHNIQUES`).
pub const ATTACK_TECHNIQUES: &[(&str, &str, &str)] = &[
    ("ARP_SPOOFING", "T1557.002", "credential_access"),
    ("PROMISCUOUS_SNIFFING", "T1040", "credential_access"),
    ("BRUTE_FORCE_ATTACK", "T1110", "credential_access"),
    ("AGGRESSIVE_PORT_SCAN", "T1046", "discovery"),
    ("REGISTERED_DEVICE_SCAN", "T1046", "discovery"),
    ("WEB_EXPLOIT_ATTEMPT", "T1190", "initial_access"),
    ("LATERAL_MOVEMENT_SMB", "T1021.002", "lateral_movement"),
    ("RANSOMWARE_PAYLOAD_DETECTED", "T1486", "impact"),
    ("CANARY_TRAP_TRIGGERED", "T1595.003", "reconnaissance"),
    // added by hand (Correzione 1): malware scan findings
    ("MALWARE_FILE_DETECTED", "T1204.002", "execution"),
    ("MALICIOUS_URL_DETECTED", "T1204.001", "execution"),
];

/// `VERTICAL_PRESETS` as JSON, keys in Python's order.
pub const VERTICAL_PRESETS_JSON: &str = r#"{"healthcare": {"id": "healthcare", "name": "Ospedali & Cliniche Mediche", "name_de": "Krankenh\u00e4user & Kliniken", "name_en": "Hospitals & Healthcare Clinics", "icon": "\ud83c\udfe5", "compliance": "EU NIS2 (Sanit\u00e0) \u2022 GDPR Dati Sensibili \u2022 IEC 60601-1 Medical Network", "compliance_de": "EU NIS2 (Gesundheit) \u2022 DSGVO Sensible Daten \u2022 IEC 60601-1 Medizintechnik", "description": "Ottimizzato per monitoraggio continuo di telemetria medica, carrelli infermieri, elettromedicali e radiologia.", "description_de": "Optimiert f\u00fcr kontinuierliche \u00dcberwachung von Patiententelemetrie, Pflegewagen, Medizinger\u00e4ten und Radiologie.", "sectors": [{"Nome": "Terapia Intensiva & Rianimazione", "Nome_de": "Intensivstation & Reanimation", "Codice": "ICU", "Tipo": "Reparto Critico", "Tipo_de": "Kritischer Bereich", "Icona": "\ud83e\ude7a", "Descrizione": "Monitoraggio continuo parametri vitali, telemetria pazienti e defibrillatori connessi.", "Descrizione_de": "Kontinuierliche \u00dcberwachung von Vitalparametern, Patiententelemetrie und Defibrillatoren."}, {"Nome": "Radiologia & Imaging Diagnostico", "Nome_de": "Radiologie & Diagnostik PACS", "Codice": "RAD", "Tipo": "Diagnostica", "Tipo_de": "Diagnostik", "Icona": "\ud83d\udd2c", "Descrizione": "Rete PACS ad altissima velocit\u00e0, Risonanza Magnetica, TAC ed ecografi medicali.", "Descrizione_de": "High-Speed-PACS-Netzwerk, MRT, CT und Ultraschallsysteme."}, {"Nome": "Corsie Degenza & Stanze Pazienti", "Nome_de": "Bettenstation & Patientenzimmer", "Codice": "WARD", "Tipo": "Degenza", "Tipo_de": "Station", "Icona": "\ud83d\udecf\ufe0f", "Descrizione": "Copertura Wi-Fi continua per carrelli infermieri mobili e palmari cartelle cliniche.", "Descrizione_de": "Nahtlose WLAN-Abdeckung f\u00fcr mobile Pflegewagen und Visiten-Tablets."}, {"Nome": "Laboratorio Analisi & Farmacia", "Nome_de": "Laboranalytik & Apotheke", "Codice": "LAB", "Tipo": "Laboratorio", "Tipo_de": "Labor", "Icona": "\ud83e\uddea", "Descrizione": "Analizzatori sangue, centrifughe automatizzate e armadi farmaceutici connessi.", "Descrizione_de": "Blutanalysatoren, automatisierte Zentrifugen und vernetzte Medikamentenschr\u00e4nke."}, {"Nome": "Pronto Soccorso & Triage", "Nome_de": "Notaufnahme & Triage", "Codice": "ER", "Tipo": "Urgenza", "Tipo_de": "Notaufnahme", "Icona": "\ud83d\ude91", "Descrizione": "Accettazione emergenze, terminali triage e connettivit\u00e0 ambulanze.", "Descrizione_de": "Notfallaufnahme, Triage-Terminals und Rettungswagen-Konnektivit\u00e4t."}], "device_types": [{"id": "Monitor Parametrico", "name": "Monitor Parametrico / Segni Vitali", "name_de": "Patientenmonitor / Vitalparameter", "icon": "\ud83e\ude7a", "dept": "Terapia Intensiva & Rianimazione"}, {"id": "Carrello Medico Mobile", "name": "Carrello Infermieri (COW) / Tablet Reparto", "name_de": "Pflegewagen (COW) / Stations-Tablet", "icon": "\ud83d\udede", "dept": "Corsie Degenza & Stanze Pazienti"}, {"id": "Workstation Radiologia", "name": "Workstation PACS / Imaging Diagnostico", "name_de": "PACS-Workstation / Bildgebung", "icon": "\ud83d\udd2c", "dept": "Radiologia & Imaging Diagnostico"}, {"id": "Pompa Infusionale", "name": "Pompa Infusionale Smart LAN/Wi-Fi", "name_de": "Intelligente Infusionspumpe LAN/WLAN", "icon": "\ud83d\udc89", "dept": "Terapia Intensiva & Rianimazione"}, {"id": "Elettromedicale", "name": "Elettromedicale / Defibrillatore Connesso", "name_de": "Medizinger\u00e4t / Vernetzter Defibrillator", "icon": "\u26a1", "dept": "Pronto Soccorso & Triage"}, {"id": "Analizzatore Laboratorio", "name": "Analizzatore Sangue / Centrifuga LAB", "name_de": "Blutanalysator / Laborzentrifuge", "icon": "\ud83e\uddea", "dept": "Laboratorio Analisi & Farmacia"}, {"id": "AP Medical Grade", "name": "Access Point Medical Grade", "name_de": "Medical-Grade Access Point", "icon": "\ud83d\udce1", "dept": "Corsie Degenza & Stanze Pazienti"}], "special_fields": [{"key": "pacs_port", "label": "Porta PACS / DICOM", "label_de": "PACS / DICOM Port", "type": "number", "default": 104, "placeholder": "es. 104 o 11112", "placeholder_de": "z.B. 104 oder 11112"}, {"key": "ae_title", "label": "DICOM AE Title", "label_de": "DICOM AE Title", "type": "text", "default": "OMNIA_PACS", "placeholder": "es. RAD_WORKSTATION_01", "placeholder_de": "z.B. RAD_WORKSTATION_01"}, {"key": "medical_priority", "label": "Priorit\u00e0 & Criticit\u00e0 Sanitaria", "label_de": "Priorit\u00e4t & Kritikalit\u00e4t (Gesundheitswesen)", "type": "select", "options": ["Life Critical H24 (Terapia)", "Paziente Ordinario (Corsia)", "Diagnostica ad Alto Flusso", "Amministrazione Sanitaria"], "options_de": ["Lebenskritisch 24/7 (Intensiv)", "Normalpatient (Station)", "Hochdurchsatz-Diagnostik", "Gesundheitsverwaltung"]}], "csv_sample_headers": ["Nome", "Tipo_Dispositivo", "Reparto", "IP_Address", "MAC_Address", "Porta_DICOM", "AE_Title", "Criticit\u00e0", "Note"], "csv_sample_rows": [["MONITOR-ICU-01", "Monitor Parametrico", "Terapia Intensiva & Rianimazione", "10.20.1.10", "00:50:56:11:22:33", "104", "ICU_MON_01", "Life Critical H24", "Letto 1 Rianimazione"], ["PACS-RAD-01", "Workstation Radiologia", "Radiologia & Imaging Diagnostico", "10.20.2.15", "00:50:56:44:55:66", "11112", "RAD_PACS_01", "Diagnostica ad Alto Flusso", "Refertazione TAC"], ["CART-NURSE-03", "Carrello Medico Mobile", "Corsie Degenza & Stanze Pazienti", "10.20.3.22", "00:50:56:77:88:99", "", "", "Paziente Ordinario", "Carrello terapia 2\u00b0 piano"]]}, "logistics": {"id": "logistics", "name": "Magazzini & Centri Logistici", "name_de": "Lager & Logistikzentren", "name_en": "Warehouses & Logistics Hubs", "icon": "\ud83d\udce6", "compliance": "Direttiva NIS2 (Logistica) \u2022 SLA H24 99.98% \u2022 WMS / ERP Continuity", "compliance_de": "EU NIS2 (Logistik) \u2022 SLA 24/7 99.98% \u2022 WMS / ERP Kontinuit\u00e4t", "description": "Configurato per prevenire cadute di connessione dei carrelli elevatori e blocchi alle linee di spedizione.", "description_de": "Konfiguriert zur Vermeidung von Verbindungsabbr\u00fcchen bei Gabelstaplern und Ausf\u00e4llen an Versandlinien.", "sectors": [{"Nome": "Corsie Muletti & Stoccaggio Alto", "Nome_de": "Staplerg\u00e4nge & Hochregallager", "Codice": "GANG", "Tipo": "Corsia Muletti", "Tipo_de": "Staplergang", "Icona": "\ud83d\ude9c", "Descrizione": "Corsie di prelievo e stoccaggio intensivo con terminali muletti e roaming predittivo.", "Descrizione_de": "Kommissionier- und Hochregalg\u00e4nge mit Staplerterminals und pr\u00e4diktivem Roaming."}, {"Nome": "Baie di Carico & Scarico Merci", "Nome_de": "Laderampen & Warenumschlag", "Codice": "GATE", "Tipo": "In/Out Hub", "Tipo_de": "Umschlagplatz", "Icona": "\ud83d\ude9a", "Descrizione": "Transito bilici, varchi RFID, terminali palmari per spunta bolle di carico.", "Descrizione_de": "LKW-Transit, RFID-Tore und Barcodescanner f\u00fcr Lieferscheine."}, {"Nome": "Packaging & Stampa Etichette", "Nome_de": "Verpackung & Etikettendruck", "Codice": "PACK", "Tipo": "Imballaggio", "Tipo_de": "Verpackung", "Icona": "\ud83d\udce6", "Descrizione": "Postazioni imballo con stampanti termiche industriali Zebra ZPL porta RAW 9100.", "Descrizione_de": "Verpackungspl\u00e4tze mit Zebra ZPL Thermo-Industriedruckern \u00fcber Port RAW 9100."}, {"Nome": "Ufficio Spedizioni & Logistica", "Nome_de": "Versandb\u00fcro & Logistikleitung", "Codice": "DISP", "Tipo": "Uffici Logistica", "Tipo_de": "Logistikb\u00fcro", "Icona": "\ud83c\udfe2", "Descrizione": "Postazioni bollettazione, gestione viaggi e terminali desktop di controllo.", "Descrizione_de": "Frachtabfertigung, Tourenplanung und Leitstand-Desktops."}], "device_types": [{"id": "Terminale Rugged", "name": "Terminale Rugged Muletto VMT", "name_de": "Staplerterminal VMT (Rugged)", "icon": "\ud83d\ude9c", "dept": "Corsie Muletti & Stoccaggio Alto"}, {"id": "Palmare Barcode", "name": "Palmare Barcode / Scanner Anello", "name_de": "Barcodescanner / Ringscanner", "icon": "\ud83d\udcdf", "dept": "Baie di Carico & Scarico Merci"}, {"id": "Stampante Etichette Zebra", "name": "Stampante Zebra Industriale RAW 9100", "name_de": "Zebra Industrie-Etikettendrucker", "icon": "\ud83d\udda8\ufe0f", "dept": "Packaging & Stampa Etichette"}, {"id": "Bilancia Industriale", "name": "Bilancia Industriale LAN / Varco RFID", "name_de": "Industriewaage LAN / RFID-Tor", "icon": "\u2696\ufe0f", "dept": "Baie di Carico & Scarico Merci"}, {"id": "Access Point Industriale", "name": "Access Point Roaming Muletti", "name_de": "Industrie-WLAN-Access-Point", "icon": "\ud83d\udce1", "dept": "Corsie Muletti & Stoccaggio Alto"}, {"id": "PC Spedizioni", "name": "PC Postazione Spedizioni / Bolle", "name_de": "Versand-PC / Frachtpapiere", "icon": "\ud83d\udda5\ufe0f", "dept": "Ufficio Spedizioni & Logistica"}], "special_fields": [{"key": "printer_ip", "label": "IP Stampante Zebra Associata (TCP 9100)", "label_de": "Zugeordnete Zebra-Drucker-IP (TCP 9100)", "type": "text", "placeholder": "es. 198.51.100.80", "placeholder_de": "z.B. 198.51.100.80"}, {"key": "roaming_ap", "label": "Antenna Wi-Fi Roaming di Riferimento", "label_de": "Referenz-WLAN-Roaming-Antenne", "type": "text", "placeholder": "es. 00:1A:2B:DD:04:01", "placeholder_de": "z.B. 00:1A:2B:DD:04:01"}, {"key": "wms_priority", "label": "SLA Continuit\u00e0 WMS / ERP", "label_de": "WMS / ERP Kontinuit\u00e4ts-SLA", "type": "select", "options": ["H24 No-Drop Roaming", "Standard Pick-and-Pack", "Batch / Spedizioni"], "options_de": ["24/7 No-Drop Roaming", "Standard Pick-and-Pack", "Batch / Versand"]}], "csv_sample_headers": ["Nome", "Tipo_Dispositivo", "Reparto", "IP_Address", "MAC_Address", "IP_Stampante_Zebra", "AP_Roaming", "Note"], "csv_sample_rows": [["MULETTO-GANG-01", "Terminale Rugged", "Corsie Muletti & Stoccaggio Alto", "192.0.2.51", "00:15:5D:11:01:01", "192.0.2.80", "00:1A:2B:DD:04:01", "Muletto Linde Corsia C"], ["ZEBRA-PACK-01", "Stampante Etichette Zebra", "Packaging & Stampa Etichette", "192.0.2.80", "00:15:5D:80:01:01", "", "", "Stampa ZPL RAW 9100"]]}, "manufacturing": {"id": "manufacturing", "name": "Fabbriche & Industria 4.0", "name_de": "Fabriken & Industrie 4.0", "name_en": "Factories & Industry 4.0", "icon": "\ud83c\udfed", "compliance": "IEC 62443 (Cybersecurity Industriale) \u2022 Segregazione IT/OT \u2022 NIS2 Manifattura", "compliance_de": "IEC 62443 (Industrielle Sicherheit) \u2022 IT/OT-Segmentierung \u2022 NIS2 Industrie", "description": "Progettato per isolare e proteggere le linee di montaggio, i PLC e i robot industriali.", "description_de": "Entwickelt zur Isolierung und Absicherung von Montagelinien, SPS-Steuerungen und Industrierobotern.", "sectors": [{"Nome": "Linee di Montaggio & Assemblaggio", "Nome_de": "Montagelinien & Fertigung", "Codice": "LINE", "Tipo": "Produzione", "Tipo_de": "Produktion", "Icona": "\ud83c\udfed", "Descrizione": "Nastro trasportatore automatizzato, banchi di montaggio e sensori IIoT.", "Descrizione_de": "Automatisierte F\u00f6rderb\u00e4nder, Montagearbeitspl\u00e4tze und IIoT-Sensoren."}, {"Nome": "Isole Robotizzate & Saldatura", "Nome_de": "Roboterzellen & Schwei\u00dftechnik", "Codice": "ROB", "Tipo": "Robotica", "Tipo_de": "Robotik", "Icona": "\ud83e\udd16", "Descrizione": "Celle robot industriali Kuka/ABB con gateway di sicurezza Profinet/Ethernet-IP.", "Descrizione_de": "Industrieroboterzellen KUKA/ABB mit Profinet/Ethernet-IP Sicherheits-Gateways."}, {"Nome": "Lavorazioni Meccaniche CNC", "Nome_de": "CNC-Zerspanung & Fr\u00e4szentren", "Codice": "CNC", "Tipo": "Lavorazioni", "Tipo_de": "Zerspanung", "Icona": "\u2699\ufe0f", "Descrizione": "Centri di lavoro a controllo numerico, torni e fresatrici connesse in rete.", "Descrizione_de": "CNC-Bearbeitungszentren, vernetzte Dreh- und Fr\u00e4smaschinen."}, {"Nome": "Quadri Elettrici & Automazione SCADA", "Nome_de": "Schaltschr\u00e4nke & SCADA/SPS", "Codice": "PLC", "Tipo": "Automazione", "Tipo_de": "Automatisierung", "Icona": "\u26a1", "Descrizione": "Quadri con PLC Siemens S7/Allen-Bradley e supervisori touch HMI.", "Descrizione_de": "Schaltschr\u00e4nke mit Siemens S7/Allen-Bradley Steuerungen und HMI-Touchpanels."}], "device_types": [{"id": "PLC Siemens", "name": "PLC Siemens S7 / Controllore OT", "name_de": "Siemens S7 SPS / OT-Steuerung", "icon": "\u26a1", "dept": "Quadri Elettrici & Automazione SCADA"}, {"id": "HMI Touchscreen", "name": "Pannello Operatore HMI Touch", "name_de": "HMI-Bedienpanel / Touchscreen", "icon": "\ud83d\udcf1", "dept": "Linee di Montaggio & Assemblaggio"}, {"id": "Robot Industriale", "name": "Cella Robotica Kuka / ABB", "name_de": "KUKA / ABB Roboterzelle", "icon": "\ud83e\udd16", "dept": "Isole Robotizzate & Saldatura"}, {"id": "Macchina CNC", "name": "Centro di Lavoro CNC / Fresatrice", "name_de": "CNC-Bearbeitungszentrum / Fr\u00e4se", "icon": "\u2699\ufe0f", "dept": "Lavorazioni Meccaniche CNC"}, {"id": "Sensore IIoT", "name": "Sensore IIoT / Smart Gateway", "name_de": "IIoT-Sensor / Smart Gateway", "icon": "\ud83d\udce1", "dept": "Linee di Montaggio & Assemblaggio"}, {"id": "Switch Industriale DIN", "name": "Switch Industriale Guida DIN", "name_de": "Hutschiene Industrie-Switch", "icon": "\ud83d\udd00", "dept": "Quadri Elettrici & Automazione SCADA"}], "special_fields": [{"key": "ot_protocol", "label": "Protocollo OT Industriale", "label_de": "Industrielles OT-Protokoll", "type": "select", "options": ["Modbus TCP (Porta 502)", "OPC-UA (Porta 4840)", "Profinet / Ethernet-IP", "MQTT IIoT Sensor"], "options_de": ["Modbus TCP (Port 502)", "OPC-UA (Port 4840)", "Profinet / Ethernet-IP", "MQTT IIoT Sensor"]}, {"key": "vlan_ot", "label": "VLAN Industriale Isolata (IEC 62443)", "label_de": "Isoliertes Industrie-VLAN (IEC 62443)", "type": "number", "default": 100, "placeholder": "es. 100 o 200", "placeholder_de": "z.B. 100 oder 200"}, {"key": "line_stop_risk", "label": "Impatto Fermo Linea (Line Down)", "label_de": "Ausfallrisiko (Line Down)", "type": "select", "options": ["Blocco Totale Impianto (Critico)", "Fermo Cella Singola", "Monitoraggio / Non Bloccante"], "options_de": ["Vollst\u00e4ndiger Anlagenstillstand (Kritisch)", "Einzelzellenausfall", "\u00dcberwachung / Nicht blockierend"]}], "csv_sample_headers": ["Nome", "Tipo_Dispositivo", "Reparto", "IP_Address", "MAC_Address", "Protocollo_OT", "VLAN_OT", "Rischio_Fermo", "Note"], "csv_sample_rows": [["PLC-LINE-01", "PLC Siemens", "Linee di Montaggio & Assemblaggio", "172.16.1.10", "00:1B:1B:01:02:03", "Modbus TCP (Porta 502)", "100", "Blocco Totale Impianto (Critico)", "Quadro Q1"], ["ROBOT-WELD-02", "Robot Industriale", "Isole Robotizzate & Saldatura", "172.16.2.20", "00:1B:1B:04:05:06", "Profinet / Ethernet-IP", "100", "Fermo Cella Singola", "Braccio KUKA Cella B"]]}, "corporate": {"id": "corporate", "name": "Uffici Aziendali & Campus", "name_de": "B\u00fcros & Unternehmenscampus", "name_en": "Corporate Offices & Campuses", "icon": "\ud83c\udfe2", "compliance": "ISO/IEC 27001 \u2022 GDPR Privacy \u2022 Zero Trust Network Access (ZTNA)", "compliance_de": "ISO/IEC 27001 \u2022 DSGVO Datenschutz \u2022 Zero Trust Network Access (ZTNA)", "description": "Ideale per aziende con postazioni impiegati, sale riunioni, data center e rete Wi-Fi ospiti protetta.", "description_de": "Ideal f\u00fcr Unternehmen mit B\u00fcroarbeitspl\u00e4tzen, Konferenzr\u00e4umen, Rechenzentrum und sicherem G\u00e4ste-WLAN.", "sectors": [{"Nome": "Uffici Direzione & Amministrazione", "Nome_de": "Gesch\u00e4ftsleitung & Verwaltung", "Codice": "EXEC", "Tipo": "Uffici", "Tipo_de": "Verwaltung", "Icona": "\ud83c\udfe2", "Descrizione": "Postazioni amministrative, contabilit\u00e0, HR e uffici dirigenziali.", "Descrizione_de": "Verwaltungsarbeitspl\u00e4tze, Buchhaltung, Personalabteilung und Direktionsb\u00fcros."}, {"Nome": "Sale Riunioni & Conferenze", "Nome_de": "Konferenz- & Besprechungsr\u00e4ume", "Codice": "CONF", "Tipo": "Collaborazione", "Tipo_de": "Kollaboration", "Icona": "\ud83d\udcfd\ufe0f", "Descrizione": "Sistemi videoconferenza Teams/Zoom, VoIP e display multimediali.", "Descrizione_de": "Videokonferenzsysteme (Teams/Zoom), VoIP und Konferenzraum-Displays."}, {"Nome": "Data Center & Sala Server", "Nome_de": "Rechenzentrum & Serverraum", "Codice": "DC", "Tipo": "Infrastruttura", "Tipo_de": "Infrastruktur", "Icona": "\ud83d\udda5\ufe0f", "Descrizione": "Armadi rack, core switch Gigabit PoE, firewall Sentinel e storage NAS.", "Descrizione_de": "Server-Racks, PoE Core-Switches, Sentinel-Firewalls und NAS-Storage."}, {"Nome": "Reception & Area Ospiti", "Nome_de": "Empfang & G\u00e4ste-WLAN", "Codice": "GUEST", "Tipo": "Accoglienza", "Tipo_de": "Empfang", "Icona": "\ud83c\udf10", "Descrizione": "Postazione concierge e rete Wi-Fi Guest con isolamento client.", "Descrizione_de": "Empfangstresen und isoliertes G\u00e4ste-WLAN mit Client-Isolation."}], "device_types": [{"id": "Workstation Desktop", "name": "Workstation Desktop PC", "name_de": "Desktop-Workstation PC", "icon": "\ud83d\udda5\ufe0f", "dept": "Uffici Direzione & Amministrazione"}, {"id": "Laptop Aziendale", "name": "Laptop Aziendale / Docking", "name_de": "Firmen-Notebook / Dockingstation", "icon": "\ud83d\udcbb", "dept": "Uffici Direzione & Amministrazione"}, {"id": "Telefono VoIP", "name": "Telefono VoIP SIP / Teams Phone", "name_de": "VoIP-Telefon SIP / Teams-Phone", "icon": "\u260e\ufe0f", "dept": "Uffici Direzione & Amministrazione"}, {"id": "Sistema Videoconferenza", "name": "Sistema Sala Riunioni / Teams Room", "name_de": "Konferenzraumsystem / Teams Room", "icon": "\ud83d\udcfd\ufe0f", "dept": "Sale Riunioni & Conferenze"}, {"id": "Server Rack", "name": "Server Rack / VM Hypervisor", "name_de": "Rack-Server / VM-Hypervisor", "icon": "\ud83d\uddc4\ufe0f", "dept": "Data Center & Sala Server"}, {"id": "Stampante Multifunzione", "name": "Stampante Multifunzione LAN A3/A4", "name_de": "Multifunktionsdrucker A3/A4", "icon": "\ud83d\udda8\ufe0f", "dept": "Uffici Direzione & Amministrazione"}, {"id": "Access Point Wi-Fi 6", "name": "Access Point Wi-Fi 6 Enterprise", "name_de": "Enterprise Wi-Fi 6 Access Point", "icon": "\ud83d\udce1", "dept": "Reception & Area Ospiti"}], "special_fields": [{"key": "vlan_id", "label": "VLAN Aziendale", "label_de": "Unternehmens-VLAN", "type": "number", "default": 10, "placeholder": "es. 10 (Corporate), 20 (Guest)", "placeholder_de": "z.B. 10 (Corporate), 20 (Gast)"}, {"key": "voip_extension", "label": "Estensione VoIP / Interno SIP", "label_de": "VoIP-Nebenstelle / SIP-Durchwahl", "type": "text", "placeholder": "es. 401 o 105", "placeholder_de": "z.B. 401 oder 105"}, {"key": "auth_8021x", "label": "Autenticazione Rete 802.1X", "label_de": "802.1X Netzwerk-Authentifizierung", "type": "select", "options": ["Attiva (Certificato WPA3-Ent)", "MAC Bypass (MAB)", "Aperta (Solo Guest)"], "options_de": ["Aktiv (WPA3-Enterprise)", "MAC Bypass (MAB)", "Offen (Nur G\u00e4ste)"]}], "csv_sample_headers": ["Nome", "Tipo_Dispositivo", "Reparto", "IP_Address", "MAC_Address", "VLAN", "Estensione_VoIP", "Note"], "csv_sample_rows": [["PC-EXEC-01", "Workstation Desktop", "Uffici Direzione & Amministrazione", "10.0.10.45", "00:0C:29:12:34:56", "10", "", "Ufficio Direzione Generale"], ["VOIP-CONF-01", "Telefono VoIP", "Sale Riunioni & Conferenze", "10.0.10.88", "00:0C:29:78:9A:BC", "10", "401", "Sala Riunioni Principale"]]}}"#;

#[cfg(test)]
mod tests {
    use super::KNOWN_VENDORS;

    #[test]
    fn vendor_prefixes_are_real_manufacturers_not_invented_or_single_devices() {
        for (prefix, name) in KNOWN_VENDORS {
            let first = u8::from_str_radix(&prefix[..2], 16).unwrap();
            // a locally administered (randomised) MAC belongs to one device, not to a vendor
            assert_eq!(first & 0x02, 0, "{prefix} {name}");
            for invented in ["Omnia", "Rugged Terminal", "Deby", "Network Device", "Network Gateway", "Industrial WiFi"] {
                assert!(!name.contains(invented), "{prefix} {name}");
            }
        }
        assert!(!KNOWN_VENDORS.iter().any(|(p, _)| *p == "10:20:30"));
    }

    #[test]
    fn preset_examples_use_documentation_addresses_not_a_home_network() {
        assert!(!super::VERTICAL_PRESETS_JSON.contains("192.168."));
    }
}

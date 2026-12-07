// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet Areas Common Localization & Helpers
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// Omnia Web Enterprise - 6 dedicated fleet & network areas
// Area 1: Structure monitor (network & area diagram: forklifts, aisles, offices)
// Area 2: LAN scanner (auto-discovery, scheduled cycles, blacklist & exceptions)
// Area 3: Network infrastructure (routers, access points, connected clients)
// Area 4: Hardware inventory (device list, quick search by name/IP/MAC, edit & delete)
// Area 5: Disconnections (detailed report, uptime before failure, pings, logs)
// Area 6: Maintenance & evaluation (operator feedback and ratings)

// Shared state and helpers of the fleet views live under Omnia.fleet (first fleet module loaded; window.Omnia comes from api_client.js)
Omnia.fleet = Omnia.fleet || {};

function getAppContentArea() {
    return document.getElementById('content-area') || document.querySelector('.content-view');
}

function locSectorName(name) {
    if (!name) return '';
    if (Omnia.storedValues && Omnia.storedValues.has(name)) return Omnia.storedValues.text(name);
    const lang = window.currentLang || 'en';
    if (lang === 'de') {
        const map = {
            'Settore Muletti - Corsia A': 'Staplerbereich - Gang A',
            'Settore Muletti - Corsia B': 'Staplerbereich - Gang B',
            'Settore Muletti - Corsia C': 'Staplerbereich - Gang C',
            'Settore Uffici & Amministrazione': 'Büro & Geschäftsleitung',
            'Settore Logistica & Spedizioni': 'Logistik, Lager & Versand',
            'Settore Officina IT & Manutenzione': 'IT-Werkstatt & Instandhaltung',
            // Presets: Ospedali / Healthcare
            'Terapia Intensiva & Rianimazione': 'Intensivstation & Reanimation',
            'Radiologia & Imaging Diagnostico': 'Radiologie & Diagnostik PACS',
            'Corsie Degenza & Stanze Pazienti': 'Bettenstation & Patientenzimmer',
            'Laboratorio Analisi & Farmacia': 'Laboranalytik & Apotheke',
            'Pronto Soccorso & Triage': 'Notaufnahme & Triage',
            // Presets: Magazzini / Logistics
            'Corsie Muletti & Stoccaggio Alto': 'Staplergänge & Hochregallager',
            'Baie di Carico & Scarico Merci': 'Laderampen & Warenumschlag',
            'Packaging & Stampa Etichette': 'Verpackung & Etikettendruck',
            'Ufficio Spedizioni & Logistica': 'Versandbüro & Logistikleitung',
            // Presets: Fabbriche / Manufacturing
            'Linee di Montaggio & Assemblaggio': 'Montagelinien & Fertigung',
            'Isole Robotizzate & Saldatura': 'Roboterzellen & Schweißtechnik',
            'Lavorazioni Meccaniche CNC': 'CNC-Zerspanung & Fräszentren',
            'Quadri Elettrici & Automazione SCADA': 'Schaltschränke & SCADA/SPS',
            // Presets: Uffici / Corporate
            'Uffici Direzione & Amministrazione': 'Geschäftsleitung & Verwaltung',
            'Sale Riunioni & Conferenze': 'Konferenz- & Besprechungsräume',
            'Data Center & Sala Server': 'Rechenzentrum & Serverraum',
            'Reception & Area Ospiti': 'Empfang & Gäste-WLAN',
            // Tipi settore
            'Reparto Critico': 'Kritischer Bereich',
            'Diagnostica': 'Diagnostik',
            'Degenza': 'Station',
            'Laboratorio': 'Labor',
            'Urgenza': 'Notaufnahme',
            'Corsia Muletti': 'Staplergang',
            'In/Out Hub': 'Umschlagplatz',
            'Imballaggio': 'Verpackung',
            'Uffici Logistica': 'Logistikbüro',
            'Produzione': 'Produktion',
            'Robotica': 'Robotik',
            'Lavorazioni': 'Zerspanung',
            'Automazione': 'Automatisierung',
            'Uffici': 'Verwaltung',
            'Collaborazione': 'Kollaboration',
            'Infrastruttura': 'Infrastruktur',
            'Accoglienza': 'Empfang'
        };
        return map[name] || name;
    }
    if (lang === 'en') {
        const enMap = {
            'Settore Muletti - Corsia A': 'Forklift Sector - Aisle A',
            'Settore Muletti - Corsia B': 'Forklift Sector - Aisle B',
            'Settore Muletti - Corsia C': 'Forklift Sector - Aisle C',
            'Settore Uffici & Amministrazione': 'Office & Administration',
            'Settore Logistica & Spedizioni': 'Logistics & Shipping',
            'Settore Officina IT & Manutenzione': 'IT Workshop & Maintenance',
            'Terapia Intensiva & Rianimazione': 'Intensive Care Unit (ICU)',
            'Radiologia & Imaging Diagnostico': 'Radiology & Diagnostic Imaging',
            'Corsie Degenza & Stanze Pazienti': 'Inpatient Wards & Rooms',
            'Laboratorio Analisi & Farmacia': 'Analytics Lab & Pharmacy',
            'Pronto Soccorso & Triage': 'Emergency Room & Triage',
            'Corsie Muletti & Stoccaggio Alto': 'Forklift Aisles & High-Bay',
            'Baie di Carico & Scarico Merci': 'Loading & Unloading Bays',
            'Packaging & Stampa Etichette': 'Packaging & Label Printing',
            'Ufficio Spedizioni & Logistica': 'Shipping & Logistics Office',
            'Linee di Montaggio & Assemblaggio': 'Assembly & Manufacturing Lines',
            'Isole Robotizzate & Saldatura': 'Robotic Cells & Welding',
            'Lavorazioni Meccaniche CNC': 'CNC Machining Centers',
            'Quadri Elettrici & Automazione SCADA': 'Electrical Panels & SCADA',
            'Uffici Direzione & Amministrazione': 'Executive & Administration',
            'Sale Riunioni & Conferenze': 'Conference & Meeting Rooms',
            'Data Center & Sala Server': 'Data Center & Server Room',
            'Reception & Area Ospiti': 'Reception & Guest Wi-Fi'
        };
        return enMap[name] || name;
    }
    return name;
}

function locSectorDesc(desc) {
    if (!desc) return '';
    const lang = window.currentLang || 'en';
    if (lang === 'de') {
        const map = {
            'Corsia stoccaggio pallet pesanti e corsia muletti alti': 'Hochregallager für Schwerlastpaletten und Schubmaststapler',
            'Corsia picking rapido e regale mediane': 'Schnell-Kommissioniergang und mittlere Regalreihen',
            'Corsia carrelli retrattili e area ricarica batterie': 'Fahrbereich für Schubmaststapler & Batterieladestation',
            'Uffici direzionali, pianificazione ordini e workstation': 'Verwaltungsbüros, Arbeitsvorbereitung und Workstations',
            'Baia di carico, pese pallet e stampanti bolle DDT': 'Laderampen, Palettenwaagen und Lieferscheindrucker',
            'Banco diagnosi terminali e muletto di riserva': 'IT-Diagnoseprüfstand und Reserve-Gabelstapler'
        };
        return map[desc] || desc;
    }
    if (lang === 'en') {
        const enMap = {
            'Corsia stoccaggio pallet pesanti e corsia muletti alti': 'Heavy pallet storage and high-reach forklift aisle',
            'Corsia picking rapido e regale mediane': 'Fast-picking aisle and middle shelf racks',
            'Corsia carrelli retrattili e area ricarica batterie': 'Reach truck lane and battery charging station',
            'Uffici direzionali, pianificazione ordini e workstation': 'Executive offices, order planning, and workstations',
            'Baia di carico, pese pallet e stampanti bolle DDT': 'Loading bay, pallet scales, and shipping label printers',
            'Banco diagnosi terminali e muletto di riserva': 'Terminal diagnostics bench and backup forklift'
        };
        return enMap[desc] || desc;
    }
    return desc;
}

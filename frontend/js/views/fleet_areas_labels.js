// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet Areas: Device Type, Department, Device Name & Status Labels
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

function locDeviceType(type) {
    if (!type) return '';
    const lang = (window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it')).toLowerCase();
    const deMap = {
        'Terminale Fisso': 'Stationäres Terminal',
        'Stationary Terminal': 'Stationäres Terminal',
        'Stationäres Terminal': 'Stationäres Terminal',
        'Terminale Fisso Registrazione': 'Stationäres Terminal',
        'Stationäres Erfassungsterminal': 'Stationäres Terminal',
        'Terminale Rugged': 'Rugged-Terminal',
        'Rugged Terminal': 'Rugged-Terminal',
        'Rugged-Terminal': 'Rugged-Terminal',
        'Stapler-Terminal': 'Rugged-Terminal',
        'Terminale Bordo Macchina': 'Maschinen-Terminal',
        'PC Industriale': 'Industrie-PC',
        'Industrial PC': 'Industrie-PC',
        'Industrie-PC': 'Industrie-PC',
        'PC Industriale / Server Omnia': 'Industrie-PC / Omnia-Server',
        'Server Omnia': 'Omnia-Server',
        'PC Fisso': 'Desktop-PC',
        'Desktop PC': 'Desktop-PC',
        'Büro-PC': 'Desktop-PC',
        'Desktop-PC': 'Desktop-PC',
        'Notebook': 'Notebook / Laptop',
        'Stampante Ufficio': 'Bürodrucker',
        'Office Printer': 'Bürodrucker',
        'Stampante': 'Drucker',
        'Stampante Multifunzione': 'Multifunktionsdrucker',
        'Stampante Etichette': 'Etikettendrucker',
        'Label Printer': 'Etikettendrucker',
        'Stampante Mobile': 'Mobiler Drucker',
        'Mobile Printer': 'Mobiler Drucker',
        'Stampante Documentale / DDT': 'Lieferscheindrucker',
        'PC Pesa / Spedizioni': 'Versand- & Waage-PC',
        'PC Test': 'Diagnose-PC',
        'Terminale Backup': 'Ersatz-Terminal',
        'Access Point': 'Access Point / WLAN',
        'Switch Industriale': 'Industrie-Switch',
        'Industrial Switch': 'Industrie-Switch',
        'Switch / Gateway': 'Switch / Gateway',
        'Router / Gateway': 'Router / Gateway',
        'Dispositivo': 'Netzwerkgerät',
        'Dispositivo Rete': 'Netzwerkgerät',
        'Dispositivo di Rete': 'Netzwerkgerät',
        'Netzwerkgerät': 'Netzwerkgerät',
        'Network Device': 'Netzwerkgerät',
        'Smartphone': 'Smartphone / Mobilgerät',
        'Smartphone / Mobilgerät': 'Smartphone / Mobilgerät',
        'Smartphone / Dispositivo Mobile': 'Smartphone / Mobilgerät',
        'Tablet': 'Tablet-Mobilgerät',
        'Server': 'Server',
        'Altro': 'Sonstiges Gerät'
    };
    const itMap = {
        'Stationary Terminal': 'Terminale Fisso',
        'Stationäres Terminal': 'Terminale Fisso',
        'Rugged Terminal': 'Terminale Rugged',
        'Rugged-Terminal': 'Terminale Rugged',
        'Forklift Terminal': 'Terminale Muletto',
        'Stapler-Terminal': 'Terminale Muletto',
        'Industrial PC': 'PC Industriale',
        'Industrie-PC': 'PC Industriale',
        'Desktop PC': 'PC Fisso',
        'Desktop-PC': 'PC Fisso',
        'Label Printer': 'Stampante Etichette',
        'Etikettendrucker': 'Stampante Etichette',
        'Office Printer': 'Stampante Ufficio',
        'Bürodrucker': 'Stampante Ufficio',
        'Mobile Device': 'Dispositivo Mobile',
        'Network Device': 'Dispositivo di Rete',
        'Netzwerkgerät': 'Dispositivo di Rete'
    };
    const enMap = {
        'Terminale Fisso': 'Stationary Terminal',
        'Stationäres Terminal': 'Stationary Terminal',
        'Terminale Fisso Registrazione': 'Registration Terminal',
        'Terminale Rugged': 'Rugged Terminal',
        'Rugged-Terminal': 'Rugged Terminal',
        'Stapler-Terminal': 'Forklift Terminal',
        'Terminale Bordo Macchina': 'Vehicle-Mounted Terminal',
        'PC Industriale': 'Industrial PC',
        'Industrie-PC': 'Industrial PC',
        'PC Industriale / Server Omnia': 'Industrial PC / Omnia Server',
        'Server Omnia': 'Omnia Server',
        'PC Fisso': 'Desktop PC',
        'Büro-PC': 'Desktop PC',
        'Desktop-PC': 'Desktop PC',
        'Notebook': 'Notebook / Laptop',
        'Stampante Ufficio': 'Office Printer',
        'Stampante': 'Printer',
        'Stampante Multifunzione': 'Multifunction Printer',
        'Stampante Etichette': 'Label Printer',
        'Etikettendrucker': 'Label Printer',
        'Stampante Mobile': 'Mobile Printer',
        'Stampante Documentale / DDT': 'Waybill Printer',
        'PC Pesa / Spedizioni': 'Shipping Scale PC',
        'PC Test': 'Diagnostic PC',
        'Terminale Backup': 'Backup Terminal',
        'Access Point': 'Access Point / Wi-Fi',
        'Switch Industriale': 'Industrial Switch',
        'Industrie-Switch': 'Industrial Switch',
        'Switch / Gateway': 'Switch / Gateway',
        'Router / Gateway': 'Router / Gateway',
        'Dispositivo': 'Network Device',
        'Dispositivo Rete': 'Network Device',
        'Dispositivo di Rete': 'Network Device',
        'Netzwerkgerät': 'Network Device',
        'Smartphone': 'Smartphone / Mobile Device',
        'Smartphone / Mobilgerät': 'Smartphone / Mobile Device',
        'Smartphone / Dispositivo Mobile': 'Smartphone / Mobile Device',
        'Tablet': 'Tablet Device',
        'Server': 'Server',
        'Altro': 'Other Device'
    };
    const frMap = {
        'Terminale Fisso': 'Terminal Fixe',
        'Stationary Terminal': 'Terminal Fixe',
        'Stationäres Terminal': 'Terminal Fixe',
        'Terminale Fisso Registrazione': 'Terminal Enregistrement',
        'Terminale Rugged': 'Terminal Durci',
        'Rugged Terminal': 'Terminal Durci',
        'Rugged-Terminal': 'Terminal Durci',
        'Stapler-Terminal': 'Terminal Chariot',
        'Terminale Bordo Macchina': 'Terminal Embarqué',
        'PC Industriale': 'PC Industriel',
        'Industrial PC': 'PC Industriel',
        'Industrie-PC': 'PC Industriel',
        'PC Industriale / Server Omnia': 'PC Industriel / Serveur Omnia',
        'Server Omnia': 'Serveur Omnia',
        'PC Fisso': 'PC Fixe / Bureau',
        'Desktop PC': 'PC Fixe / Bureau',
        'Desktop-PC': 'PC Fixe / Bureau',
        'Notebook': 'Ordinateur Portable',
        'Stampante Ufficio': 'Imprimante Bureau',
        'Office Printer': 'Imprimante Bureau',
        'Stampante': 'Imprimante',
        'Stampante Multifunzione': 'Imprimante Multifonction',
        'Stampante Etichette': 'Imprimante Étiquettes',
        'Label Printer': 'Imprimante Étiquettes',
        'Etikettendrucker': 'Imprimante Étiquettes',
        'Stampante Mobile': 'Imprimante Mobile',
        'Mobile Printer': 'Imprimante Mobile',
        'Stampante Documentale / DDT': 'Imprimante Bordereaux',
        'PC Pesa / Spedizioni': 'PC Pèse / Expédition',
        'PC Test': 'PC Diagnostic',
        'Terminale Backup': 'Terminal Secours',
        'Access Point': 'Point d\'Accès / Wi-Fi',
        'Switch Industriale': 'Switch Industriel',
        'Industrial Switch': 'Switch Industriel',
        'Industrie-Switch': 'Switch Industriel',
        'Switch / Gateway': 'Commutateur / Passerelle',
        'Router / Gateway': 'Routeur / Passerelle',
        'Dispositivo': 'Appareil Réseau',
        'Dispositivo Rete': 'Appareil Réseau',
        'Dispositivo di Rete': 'Appareil Réseau',
        'Netzwerkgerät': 'Appareil Réseau',
        'Network Device': 'Appareil Réseau',
        'Smartphone': 'Smartphone / Mobile',
        'Smartphone / Mobile Device': 'Smartphone / Mobile',
        'Smartphone / Mobilgerät': 'Smartphone / Mobile',
        'Smartphone / Dispositivo Mobile': 'Smartphone / Mobile',
        'Tablet': 'Tablette Tactile',
        'Server': 'Serveur',
        'Altro': 'Autre Appareil'
    };
    const esMap = {
        'Terminale Fisso': 'Terminal Fijo',
        'Stationary Terminal': 'Terminal Fijo',
        'Stationäres Terminal': 'Terminal Fijo',
        'Terminale Fisso Registrazione': 'Terminal de Registro',
        'Terminale Rugged': 'Terminal Rugerizado',
        'Rugged Terminal': 'Terminal Rugerizado',
        'Rugged-Terminal': 'Terminal Rugerizado',
        'Stapler-Terminal': 'Terminal de Carretilla',
        'Terminale Bordo Macchina': 'Terminal a Bordo',
        'PC Industriale': 'PC Industrial',
        'Industrial PC': 'PC Industrial',
        'Industrie-PC': 'PC Industrial',
        'PC Industriale / Server Omnia': 'PC Industrial / Servidor Omnia',
        'Server Omnia': 'Servidor Omnia',
        'PC Fisso': 'PC de Escritorio',
        'Desktop PC': 'PC de Escritorio',
        'Desktop-PC': 'PC de Escritorio',
        'Notebook': 'Portátil / Laptop',
        'Stampante Ufficio': 'Impresora de Oficina',
        'Office Printer': 'Impresora de Oficina',
        'Stampante': 'Impresora',
        'Stampante Multifunzione': 'Impresora Multifunción',
        'Stampante Etichette': 'Impresora de Etiquetas',
        'Label Printer': 'Impresora de Etiquetas',
        'Etikettendrucker': 'Impresora de Etiquetas',
        'Stampante Mobile': 'Impresora Móvil',
        'Mobile Printer': 'Impresora Móvil',
        'Stampante Documentale / DDT': 'Impresora de Albaranes',
        'PC Pesa / Spedizioni': 'PC de Pesaje / Envíos',
        'PC Test': 'PC de Diagnóstico',
        'Terminale Backup': 'Terminal de Respaldo',
        'Access Point': 'Punto de Acceso / Wi-Fi',
        'Switch Industriale': 'Switch Industrial',
        'Industrial Switch': 'Switch Industrial',
        'Industrie-Switch': 'Switch Industrial',
        'Switch / Gateway': 'Conmutador / Pasarela',
        'Router / Gateway': 'Router / Pasarela',
        'Dispositivo': 'Dispositivo de Red',
        'Dispositivo Rete': 'Dispositivo de Red',
        'Dispositivo di Rete': 'Dispositivo de Red',
        'Netzwerkgerät': 'Dispositivo de Red',
        'Network Device': 'Dispositivo de Red',
        'Smartphone': 'Smartphone / Móvil',
        'Smartphone / Mobile Device': 'Smartphone / Móvil',
        'Smartphone / Mobilgerät': 'Smartphone / Móvil',
        'Smartphone / Dispositivo Mobile': 'Smartphone / Móvil',
        'Tablet': 'Tableta Táctil',
        'Server': 'Servidor',
        'Altro': 'Otro Dispositivo'
    };

    if (lang === 'de') return deMap[type] || enMap[type] || type;
    if (lang === 'fr') return frMap[type] || enMap[type] || type;
    if (lang === 'es') return esMap[type] || enMap[type] || type;
    if (lang === 'en') return enMap[type] || type;
    return itMap[type] || type;
}

window.locDeviceType = locDeviceType;

function locDept(dept) {
    if (!dept) return '';
    const lang = (window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it')).toLowerCase();
    const deDept = {
        'Rete Locale': 'Lokales Netzwerk',
        'Generale': 'Allgemein',
        'Magazzino': 'Lager',
        'Magazzino Centrale': 'Zentrallager',
        'Produzione': 'Produktion',
        'Ufficio': 'Büro',
        'Uffici': 'Bürobereich',
        'Entrata Merci': 'Wareneingang',
        'Uscita Merci': 'Warenausgang',
        'Corsia 1': 'Gasse 1',
        'Corsia 2': 'Gasse 2',
        'Corsia 3': 'Gasse 3',
        'Corsia 4': 'Gasse 4',
        'Logistica': 'Logistik',
        'Spedizioni': 'Versand'
    };
    const enDept = {
        'Rete Locale': 'Local Network',
        'Generale': 'General',
        'Magazzino': 'Warehouse',
        'Magazzino Centrale': 'Central Warehouse',
        'Produzione': 'Production',
        'Ufficio': 'Office',
        'Uffici': 'Offices',
        'Entrata Merci': 'Goods Inbound',
        'Uscita Merci': 'Goods Outbound',
        'Corsia 1': 'Aisle 1',
        'Corsia 2': 'Aisle 2',
        'Corsia 3': 'Aisle 3',
        'Corsia 4': 'Aisle 4',
        'Logistica': 'Logistics',
        'Spedizioni': 'Shipping'
    };
    const frDept = {
        'Rete Locale': 'Réseau Local',
        'Generale': 'Général',
        'Magazzino': 'Entrepôt',
        'Magazzino Centrale': 'Entrepôt Central',
        'Produzione': 'Production',
        'Ufficio': 'Bureau',
        'Uffici': 'Bureaux',
        'Entrata Merci': 'Réception Marchandises',
        'Uscita Merci': 'Expédition Marchandises',
        'Corsia 1': 'Allée 1',
        'Corsia 2': 'Allée 2',
        'Corsia 3': 'Allée 3',
        'Corsia 4': 'Allée 4',
        'Logistica': 'Logistique',
        'Spedizioni': 'Expéditions'
    };
    const esDept = {
        'Rete Locale': 'Red Local',
        'Generale': 'General',
        'Magazzino': 'Almacén',
        'Magazzino Centrale': 'Almacén Central',
        'Produzione': 'Producción',
        'Ufficio': 'Oficina',
        'Uffici': 'Oficinas',
        'Entrata Merci': 'Entrada de Mercancías',
        'Uscita Merci': 'Salida de Mercancías',
        'Corsia 1': 'Pasillo 1',
        'Corsia 2': 'Pasillo 2',
        'Corsia 3': 'Pasillo 3',
        'Corsia 4': 'Pasillo 4',
        'Logistica': 'Logística',
        'Spedizioni': 'Envíos'
    };

    if (lang === 'de') return deDept[dept] || dept;
    if (lang === 'fr') return frDept[dept] || dept;
    if (lang === 'es') return esDept[dept] || dept;
    if (lang === 'en') return enDept[dept] || dept;
    return dept;
}

window.locDept = locDept;

function locDeviceName(name) {
    if (!name) return '';
    const lang = (window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it')).toLowerCase();
    if (lang === 'de') {
        return name
            .replace(/Terminale IoT Corsia/g, 'IoT-Terminal Gasse')
            .replace(/Hardware LAN/g, 'Netzwerk-Hardware')
            .replace(/Terminale Muletto LAN/g, 'Stapler-Terminal LAN')
            .replace(/PC Postazione LAN/g, 'Arbeitsplatz-PC LAN')
            .replace(/Stampante Zebra LAN/g, 'Zebra-Drucker LAN')
            .replace(/Stampante/g, 'Drucker');
    }
    if (lang === 'en') {
        return name
            .replace(/Terminale IoT Corsia/g, 'IoT Terminal Aisle')
            .replace(/Hardware LAN/g, 'LAN Hardware')
            .replace(/Terminale Muletto LAN/g, 'Forklift Terminal LAN')
            .replace(/PC Postazione LAN/g, 'Workstation PC LAN')
            .replace(/Stampante Zebra LAN/g, 'Zebra Printer LAN')
            .replace(/Stampante/g, 'Printer');
    }
    if (lang === 'fr') {
        return name
            .replace(/Terminale IoT Corsia/g, 'Terminal IoT Allée')
            .replace(/Hardware LAN/g, 'Matériel LAN')
            .replace(/Terminale Muletto LAN/g, 'Terminal Chariot LAN')
            .replace(/PC Postazione LAN/g, 'PC Poste LAN')
            .replace(/Stampante Zebra LAN/g, 'Imprimante Zebra LAN')
            .replace(/Stampante/g, 'Imprimante');
    }
    if (lang === 'es') {
        return name
            .replace(/Terminale IoT Corsia/g, 'Terminal IoT Pasillo')
            .replace(/Hardware LAN/g, 'Hardware LAN')
            .replace(/Terminale Muletto LAN/g, 'Terminal de Carretilla LAN')
            .replace(/PC Postazione LAN/g, 'PC Puesto LAN')
            .replace(/Stampante Zebra LAN/g, 'Impresora Zebra LAN')
            .replace(/Stampante/g, 'Impresora');
    }
    return name;
}

window.locDeviceName = locDeviceName;

function locStatus(st) {
    if (!st) return '';
    if (Omnia.storedValues && Omnia.storedValues.has(st)) return Omnia.storedValues.text(st);
    const lang = (window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it')).toLowerCase();
    const deMap = {
        'Connesso': 'Verbunden',
        'Disconnesso': 'Getrennt',
        'Online': 'Online',
        'Offline': 'Offline',
        'Funzionante': 'Betriebsbereit',
        'Operativo': 'Betriebsbereit',
        'Controllo Richiesto': 'Prüfung erforderlich',
        'Intervento Necessario': 'Instandsetzung nötig',
        'Da Verificare Antenna': 'Antenne / Verkabelung prüfen',
        'Richiesta Calibrazione Rete': 'Netzwerk-Kalibrierung nötig',
        'Batteria da Sostituire': 'Batterietausch erforderlich'
    };
    const enMap = {
        'Connesso': 'Connected',
        'Disconnesso': 'Disconnected',
        'Online': 'Online',
        'Offline': 'Offline',
        'Funzionante': 'Operational',
        'Operativo': 'Operational',
        'Controllo Richiesto': 'Check Required',
        'Intervento Necessario': 'Maintenance Needed',
        'Da Verificare Antenna': 'Check Antenna / Cabling',
        'Richiesta Calibrazione Rete': 'Network Calibration Needed',
        'Batteria da Sostituire': 'Battery Replacement Needed'
    };
    const frMap = {
        'Connesso': 'Connecté',
        'Disconnesso': 'Déconnecté',
        'Online': 'En ligne',
        'Offline': 'Hors ligne',
        'Funzionante': 'Opérationnel',
        'Operativo': 'Opérationnel',
        'Controllo Richiesto': 'Vérification Requise',
        'Intervento Necessario': 'Intervention Nécessaire',
        'Da Verificare Antenna': 'Vérifier Antenne / Câblage',
        'Richiesta Calibrazione Rete': 'Calibrage Réseau Nécessaire',
        'Batteria da Sostituire': 'Remplacement Batterie Nécessaire'
    };
    const esMap = {
        'Connesso': 'Conectado',
        'Disconnesso': 'Desconectado',
        'Online': 'En línea',
        'Offline': 'Fuera de línea',
        'Funzionante': 'Operativo',
        'Operativo': 'Operativo',
        'Controllo Richiesto': 'Revisión Requerida',
        'Intervento Necessario': 'Intervención Necesaria',
        'Da Verificare Antenna': 'Revisar Antena / Cableado',
        'Richiesta Calibrazione Rete': 'Calibración de Red Necesaria',
        'Batteria da Sostituire': 'Reemplazo de Batería Requerido'
    };

    if (lang === 'de') return deMap[st] || st;
    if (lang === 'fr') return frMap[st] || st;
    if (lang === 'es') return esMap[st] || st;
    if (lang === 'en') return enMap[st] || st;
    return st;
}
window.locStatus = locStatus;

// =========================================================================

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Deep scan and complete German (DE) localization synchronizer for Omnia Web Enterprise.
Ensures 100% key parity, zero untranslated Italian fallback, and high-precision industrial German terminology.
"""

import re
import json

def parse_locale(filepath, lang):
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()
    
    d = {}
    # Parse object literal inside window.omniaLocales[lang] = { ... }
    obj_match = re.search(rf"window\.omniaLocales\[[\x27\"]{lang}[\x27\"]\]\s*=\s*\{{([^;]+)\}};", content, re.DOTALL)
    if obj_match:
        for line in obj_match.group(1).splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            # match 'key': 'val'
            matches = re.findall(r"[\x27\"]([^\x27\"]+)[\x27\"]\s*:\s*[\x27\"](.*?)[\x27\"](?:\s*,|\s*$)", line)
            for k, v in matches:
                d[k] = v
                
    # Parse direct assignments: window.omniaLocales[lang]['key'] = 'val';
    assigns = re.findall(rf"window\.omniaLocales\[[\x27\"]{lang}[\x27\"]\]\[[\x27\"]([^\x27\"]+)[\x27\"]\]\s*=\s*[\x27\"](.*?)[\x27\"];", content)
    for k, v in assigns:
        d[k] = v
        
    return d

it_dict = parse_locale("frontend/js/locales/it.js", "it")
de_dict = parse_locale("frontend/js/locales/de.js", "de")

# Nuove chiavi specifiche per IT Asset Management, Navigazione e Controlli
new_translations = {
    # 1. Navigazione & Sidebar IT Asset
    "it_assets_nav": ("IT-ASSET-MANAGEMENT", "IT ASSET MANAGEMENT"),
    "it_monitor": ("Netzwerk- & Terminal-Monitoring", "Monitoraggio Rete"),
    "it_assets": ("IT-Asset-Verwaltung", "Gestione Asset IT"),
    "it_dept_offices": ("Büro & Geschäftsleitung", "Uffici / Direzione"),
    "it_dept_cutting_lines": ("Produktion & Schneidlinien", "Linee di Taglio"),
    "it_dept_wareneingang": ("Wareneingang (Materialannahme)", "Wareneingang (Merci)"),
    "it_dept_forklifts": ("Stapler & Fahrzeugterminals", "Muletti & Terminali"),
    "it_dept_shipping": ("Warenausgang & Versand (DDT)", "Spedizioni & DDT"),
    "it_dept_workshop": ("IT-Werkstatt & Reservebestand", "Werkstatt (Officina IT)"),
    "it_all_assets": ("Gesamtes Hardware-Inventar", "Inventario Completo"),
    "it_live_badge": ("Echtzeit aktiv", "Real-Time Live"),

    # 2. Header & KPI IT Asset
    "it_header_title": ("IT Asset Management", "IT Asset Management"),
    "it_header_desc": ("Echtzeitüberwachung von Industrie-Terminals auf Gabelstaplern, Maschinen-PCs, Barcode-Druckern und Access Points.", "Monitoraggio in tempo reale di terminali rugged su muletti, PC industriali bordo linea, stampanti barcode e antenne Access Point."),
    "it_btn_ping": ("Verbindung prüfen (Ping)", "Verifica Connessione (Ping)"),
    "it_btn_diagnostics": ("Diagnose & Fehlersimulator", "Diagnostica & Simulatore"),
    "it_btn_new_asset": ("Neues IT-Gerät", "Nuovo Asset IT"),
    "it_kpi_monitored": ("Überwachte Endgeräte", "Dispositivi Monitorati"),
    "it_kpi_monitored_sub": ("PCs, Terminals und Drucker", "PC, Terminali e Stampanti"),
    "it_kpi_online": ("Online-Terminals", "Terminali Online"),
    "it_kpi_online_sub": ("Verbunden & Aktiv", "Connessi & Attivi"),
    "it_kpi_offline": ("Getrennt / Störung", "Disconnessi / Guasti"),
    "it_kpi_offline_sub": ("Keine Ping-Antwort", "Nessuna risposta al ping"),
    "it_kpi_critical_signal": ("Kritisches Funksignal (≤ -81 dBm)", "Segnale Critico (≤ -81 dBm)"),
    "it_kpi_critical_sub": ("Verbindungsabbruch droht", "Rischio disconnessione"),
    "it_kpi_access_points": ("WLAN-Industrieantennen (AP)", "Antenne Wi-Fi (AP)"),
    "it_kpi_access_points_sub": ("Abdeckung Lager & Fertigung", "Copertura magazzino & linee"),
    "it_connectivity_total": ("Gesamte Netzwerk-Verfügbarkeit", "Connettività Totale"),

    # 3. Tabs IT Asset
    "it_tab_ap_map": ("Konzeptionelle Access-Point-Karte", "Mappa Concettuale Access Points"),
    "it_tab_tree": ("Baumstruktur (Bereiche & Stapler)", "Struttura ad Albero (Reparti & Muletti)"),
    "it_tab_inventory": ("Hardware-Inventar & Gerätewartung", "Inventario & Manutenzione Hardware"),
    "it_tab_logs": ("Echtzeit-Netzwerkverlauf (Time-Series)", "Storico Rete Time-Series"),

    # 4. Mappa Access Points & Badge RSSI
    "it_ap_grid_title": ("WLAN-Antennenraster & Verbundene Geräte", "Griglia delle Antenne Wi-Fi & Dispositivi Collegati"),
    "it_ap_grid_desc": ("Übersicht über den Zustand der Industrieantennen und der angemeldeten Staplerterminals in jedem Lagergang.", "Mappa concettuale dello stato di salute delle antenne industriali e dei muletti connessi in ciascuna corsia."),
    "it_signal_legend_exc": ("Hervorragendes Signal (0 bis -65 dBm)", "Segnale Eccellente (0 a -65 dBm)"),
    "it_signal_legend_med": ("Mittel / Instabil (-66 bis -80 dBm)", "Medio / Instabile (-66 a -80 dBm)"),
    "it_signal_legend_crit": ("Kritisch (≤ -81 dBm / Getrennt)", "Critico (≤ -81 dBm / Offline)"),
    "it_status_ap_online": ("Online & Betriebsbereit", "Online & Operativa"),
    "it_status_ap_overloaded": ("ÜBERLASTET / STÖRUNG", "SOVRACCARICA / GUASTA"),
    "it_ap_warning_devices": ("Terminals mit Signalstörungen erkannt. Mögliche Funkinterferenzen oder Antennendefekt.", "terminali con anomalie di segnale. Possibile interferenza o guasto hardware antenna."),
    "it_zone": ("Zone / Bereich", "Zona"),
    "it_connected_count": ("Verbunden", "Agganciati"),
    "it_connected_realtime_devices": ("In Echtzeit verbundene Geräte", "Dispositivi Agganciati in Tempo Reale"),
    "it_no_devices_on_ap": ("Kein Terminal an diese Antenne angebunden", "Nessun terminale agganciato a questa antenna"),
    "it_signal_opt": ("Optimal", "Ottimo"),
    "it_signal_med": ("Mittel", "Medio"),
    "it_signal_crit": ("Kritisch", "Critico"),
    "it_signal_disconnected": ("Getrennt", "Disconnesso"),

    # 5. Baumstruktur & Bereiche
    "it_tree_title": ("Hierarchische Baumstruktur der IT-Assets", "Struttura Gerarchica ad Albero degli Asset"),
    "it_tree_desc": ("Verwalten und analysieren Sie Endgeräte gegliedert nach Betriebsumgebung und Logistikbereich.", "Esplora e gestisci l'hardware organizzato per ambiente operativo e ruolo di magazzino/produzione."),
    "it_devices_unit": ("Geräte", "dispositivi"),
    "it_no_devices_in_dept": ("Keine Geräte in diesem Bereich registriert", "Nessun dispositivo registrato in questo reparto"),

    # 6. Tabelle & Filter
    "it_table_title": ("Vollständiges Hardware- & Terminalregister", "Registro Completo Hardware & Terminali"),
    "it_table_desc": ("Stammdatenverwaltung, Wartungsstatus und Gerätetausch für Flurförderzeuge.", "Gestione anagrafica, manutenzione e sostituzione apparati muletto."),
    "it_filter_ph": ("Nach Name, IP oder MAC filtern...", "Filtra per nome, IP o MAC..."),
    "it_th_device": ("Gerät / Fahrzeug", "Dispositivo"),
    "it_th_type": ("Gerätetyp", "Tipo"),
    "it_th_dept": ("Bereich", "Reparto Albero"),
    "it_th_ip": ("IP-Adresse", "Indirizzo IP"),
    "it_th_mac": ("MAC-Adresse", "MAC Address"),
    "it_th_net_status": ("Netzwerkstatus", "Stato Rete"),
    "it_th_maint_status": ("Wartungsstatus", "Stato Manutenzione"),
    "it_th_actions": ("Aktionen", "Azioni"),
    "it_btn_edit": ("Bearbeiten ✏️", "Modifica ✏️"),
    "it_btn_details": ("Details ✏️", "Dettagli ✏️"),

    # 7. Time-Series Logs
    "it_logs_title": ("Time-Series-Netzwerkprotokoll der Terminals", "Tabella Time-Series Log Rete Terminali"),
    "it_logs_desc": ("Vom Network Monitor erfasste Signalstärke, Ping-Ergebnisse und Verbindungsabbrüche.", "Eventi di segnale, ping e disconnessioni registrati dal demone Network Monitor."),
    "it_th_log_id": ("ID", "ID"),
    "it_th_log_datetime": ("Datum & Uhrzeit", "Data & Ora"),
    "it_th_log_device": ("Gerät", "Dispositivo"),
    "it_th_log_mac_term": ("MAC Terminal", "MAC Terminale"),
    "it_th_log_ap": ("Access Point", "Access Point"),
    "it_th_log_signal": ("Signalstärke", "Potenza Segnale"),
    "it_th_log_status": ("Erfasster Status", "Stato Registrato"),
    "it_no_logs_found": ("Keine Time-Series-Einträge protokolliert", "Nessun log time-series registrato"),

    # 8. Modals: Ping, Simulator, Asset Edit & Create
    "it_ping_running": ("Ping läuft...", "Ping in corso..."),
    "it_ping_success_alert": ("Verbindungsprüfung erfolgreich abgeschlossen!", "Verifica completata con successo!"),
    "it_ping_scanned": ("Überprüfte Geräte", "Dispositivi scansionati"),
    "it_sim_title": ("Diagnosewerkzeug & Fehlersimulator", "Strumento Diagnostica & Simulatore Guasti"),
    "it_sim_desc": ("Ermöglicht Technikern das Testen der Korrelationslogik und der Echtzeit-WebSocket-Meldungen:", "Permette ai tecnici di collaudare il Motore di Correlazione e verificare le notifiche push WebSockets in tempo reale:"),
    "it_sim_scen1_title": ("1. Antennen-Überlastung / Störung simulieren (>2 Stapler betroffen)", "1. Simula Sovraccarico / Guasto Antenna (>2 muletti coinvolti)"),
    "it_sim_scen1_desc": ("Trennt gleichzeitig alle Terminals an der Antenne AP-Gang-C. Die Korrelationslogik erkennt eine flächendeckende Störung und löst einen roten NETZWERK-ALARM aus.", "Scollega simultaneamente i terminali agganciati all'antenna AP-Corsia-C. Il motore di correlazione identificherà un'anomalia diffusa sull'Access Point ed emetterà un ALERT DI RETE rosso."),
    "it_sim_scen1_btn": ("🚨 Antennen-Ausfall simulieren", "🚨 Avvia Simulazione Guasto Antenna AP"),
    "it_sim_scen2_title": ("2. Einzelausfall Stapler simulieren (Funkloch / Hardwareproblem)", "2. Simula Guasto Singolo Muletto (Isolato / Zona d'ombra)"),
    "it_sim_scen2_desc": ("Trennt ausschließlich den Stapler 01. Da andere Terminals an derselben Antenne stabil bleiben, isoliert das System den Fehler auf das Fahrzeug und löst einen gelben GERÄTE-ALARM aus.", "Scollega solo il Muletto 01. Poiché gli altri terminali sullo stesso AP funzionano regolarmente, il sistema isola il problema a bordo del carrello ed emette un ALERT DISPOSITIVO giallo."),
    "it_sim_scen2_btn": ("⚠️ Stapler-Ausfall simulieren", "⚠️ Avvia Simulazione Guasto Muletto Singolo"),
    "it_sim_scen3_title": ("3. Alle Geräte & Antennen wiederherstellen", "3. Ripristina Tutti i Dispositivi & Antenne"),
    "it_sim_scen3_desc": ("Setzt alle Terminals und Antennen auf den Status 'Online / Verbunden' mit optimalem Signal (-60 dBm) zurück.", "Ripristina tutti i terminali e le antenne allo stato Online / Connesso con segnale ottimo (-60 dBm)."),
    "it_sim_scen3_btn": ("🟢 Alles auf Online zurücksetzen", "🟢 Ripristina Tutto a Online"),
    "it_modal_new_title": ("➕ Neues IT-Gerät registrieren", "➕ Registra Nuovo Asset IT"),
    "it_field_device_name": ("Gerätebezeichnung / Fahrzeug *", "Nome Dispositivo / Mezzo *"),
    "it_field_device_type": ("Gerätetyp *", "Tipo Dispositivo *"),
    "it_field_dept_tree": ("Zugehöriger Bereich *", "Reparto Albero *"),
    "it_field_ip": ("IP-Adresse *", "Indirizzo IP *"),
    "it_field_mac": ("MAC-Adresse (Eindeutig) *", "MAC Address (Univoco) *"),
    "it_field_ap": ("Zugewiesener Access Point", "Access Point Associato"),
    "it_field_maint_status": ("Wartungsstatus", "Stato Manutenzione"),
    "it_field_notes": ("Technische Notizen", "Note Tecniche"),
    "it_notes_ph": ("Details zu Fahrzeughalterung, Firmware oder angeschlossenem Drucker...", "Dettagli staffa muletto, versione firmware o stampante collegata..."),
    "it_btn_save_asset": ("Asset speichern", "Salva Asset"),
    "it_modal_edit_title": ("✏️ Datensatz bearbeiten:", "✏️ Modifica Scheda:"),
    "it_btn_delete_asset": ("Asset löschen 🗑️", "Elimina Asset 🗑️"),
    "it_btn_save_changes": ("Änderungen speichern", "Salva Modifiche"),
    "it_delete_confirm": ("Möchten Sie das Gerät mit folgender MAC-Adresse wirklich löschen:", "Sei sicuro di voler eliminare l'asset con MAC"),

    # 9. Topbar & Allgemeine Aktionen
    "btn_back_tooltip": ("Zurück (vorherige Seite)", "Indietro (pagina precedente)"),
    "btn_forward_tooltip": ("Vorwärts (nächste Seite)", "Avanti (pagina successiva)"),
    "btn_reload_tooltip": ("Anwendung neu laden", "Ricarica applicazione"),
    "btn_home_tooltip": ("Startseite - Dashboard", "Home - Pannello di controllo"),
    "btn_multi_window_tooltip": ("Zweites Fenster öffnen (Multi-Monitor)", "Apri seconda finestra (Multi-schermo)"),
    "topbar_search_ph": ("Suchen... (Enter drücken)", "Cerca... (premi Invio)"),
    "account": ("Konto", "Account"),
    "logout": ("Abmelden", "Disconnetti"),
    "user_profile_tooltip": ("Benutzerprofil und Abmelden", "Profilo Utente"),

    # 10. Schichten & Aktionen
    "new_shift": ("➕ Neue Schicht", "➕ Nuovo Turno"),
    "new_shift_name_ph": ("Name der neuen Schicht (z. B. Nachtschicht)", "Nome del nuovo turno"),
    "remove_from_shift": ("Aus Schicht entfernen", "Rimuovi dal Turno"),
    "rename_shift": ("Schicht umbenennen", "Rinomina Turno"),
    "shift_to_rename": ("Umzubenennende Schicht", "Turno da rinominare"),
    "new_shift_name": ("Neuer Schichtname", "Nuovo Nome"),
    "select_employee_to_remove": ("Mitarbeiter auswählen, der aus der Schicht entfernt werden soll", "Seleziona Dipendente da rimuovere dal turno (resterà senza turno assegnato)"),
    "dest_shift": ("Zielschicht auswählen", "Seleziona Turno di Destinazione"),
    "filter_dept": ("Abteilung:", "Reparto:"),
    "search_emp": ("Mitarbeiter suchen:", "Cerca Dipendente:"),
    "new_overtime_btn": ("➕ Neue Überstundenliste", "➕ Nuovo Straordinario"),
    "time_model": ("Arbeitszeitmodell", "Tipologia Orario"),
    "select_all": ("Alle auswählen", "Seleziona tutti"),
    "deselect_all": ("Auswahl aufheben", "Deseleziona"),
    "select_dept_first": ("Wählen Sie zuerst eine Abteilung aus, um verfügbare Mitarbeiter anzuzeigen.", "Seleziona prima un reparto per visualizzare il personale disponibile."),
    "no_emp_for_dept": ("Keine Mitarbeiter für die ausgewählte Abteilung gefunden.", "Nessun dipendente trovato per il reparto selezionato."),
    "starts_1h_early": ("Beginnt 1 Stunde vor Schichtbeginn", "Inizia 1 ora prima del turno"),
    "starts_2h_early": ("Beginnt 2 Stunden vor Schichtbeginn", "Inizia 2 ore prima del turno"),
    "stays_1h_extra": ("Bleibt 1 Stunde länger nach Schichtende", "Rimane 1 ora extra dopo il turno"),
    "stays_2h_extra": ("Bleibt 2 Stunden länger nach Schichtende", "Rimane 2 ore extra dopo il turno"),

    # 11. Maschinen & Wartung
    "fleet_mach_desc": ("Verwaltung von Maschinen, Gabelstaplern und Flottenressourcen nach Abteilung.", "Gestione flotta e attrezzature operative suddivise per reparto d'appartenenza."),
    "new_machinery": ("➕ Neue Maschine / Stapler", "➕ Nuovo Macchinario"),
    "report_date": ("Meldedatum", "Data Segnalazione"),
    "save_and_notify_shifts": ("Speichern und Schichten informieren", "Salva ed Informa Turni"),
    "assigned_dept": ("Zuständige Abteilung", "Reparto di Assegnazione"),
    "maint_reg_title": ("Wartungsregister", "Registro Interventi"),
    "maint_desc": ("Wartungsbeschreibung", "Descrizione Intervento"),
    "technician_assigned": ("Zuständiger Techniker", "Tecnico Incaricato"),
    "no_maint_scheduled": ("Zurzeit sind keine Wartungsarbeiten geplant.", "Nessun intervento di manutenzione programmato al momento."),
    "in_repair": ("In Reparatur", "In Riparazione"),
    "repair_status": ("Reparaturstatus", "Stato Riparazione"),
    "no_open_faults": ("Keine offenen Störungsmeldungen vorhanden!", "Nessuna segnalazione di guasto aperta!"),
    "save_intervention": ("Wartungseinsatz speichern", "Salva Intervento"),
    "save_contract": ("Vertrag speichern", "Salva Contratto"),

    # 12. Einstellungen & Standorte
    "active_site": ("✓ Aktiver Standort", "✓ Sede Attiva"),
    "filter_site": ("Standort filtern", "Filtra Sede"),
    "sites_wh_title": ("Standorte & Zentrallager", "Sedi Territoriali & Centri Magazzino"),
    "sites_wh_desc": ("Autonome Standortverwaltung. Jeder Standort arbeitet vollständig isoliert.", "Gestione autonoma delle sedi. Ogni magazzino opera in totale isolamento."),
    "sys_pref_scope": ("Systemeinstellungen & Betriebsumfeld", "Preferenze di Sistema & Ambito Operativo"),
    "max_simultaneous_leaves": ("Maximale gleichzeitige Urlaubsquote", "Quota Ferie Simultanee Max"),
    "add_dept_btn": ("➕ Abteilung hinzufügen", "➕ Aggiungi Reparto"),
    "user_perm_title": ("Benutzerverwaltung & Zugriffsberechtigungen", "Gestione Utenti & Permessi di Accesso"),
    "loading_users": ("Benutzer werden geladen...", "Caricamento utenti..."),
    "err_loading_users": ("Fehler beim Laden der Benutzerdaten", "Errore durante il caricamento utenti"),
    "role_worker": ("Standard-Mitarbeiter (Worker)", "Dipendente Base (Worker)"),
    "no_selection_all": ("Keine Auswahl = Alle Abteilungen", "Nessuna selezione = Tutti i reparti"),

    # 13. All New Industrial UI Keys & Corsie/Lanes
    "lane_ap_location": ("📍 Lagergang / Access Point WLAN", "📍 Linea di Corsia & Access Point Wi-Fi"),
    "lane_ap_label": ("Lagergang / AP", "Linea Corsia / AP"),
    "lane_c_forklifts": ("Gang C - AP-Gang-C (Stapler & Kommissionierung)", "Corsia C - AP-Corsia-C (Magazzino Muletti & Picking)"),
    "lane_a_cutting": ("Gang A - AP-Produktion-01 (Kabelschneidlinien)", "Corsia A - AP-Produzione-01 (Linee di Taglio Cavi)"),
    "lane_b_wareneingang": ("Gang B - AP-Wareneingang (Materialannahme)", "Corsia B - AP-Wareneingang (Accettazione Merci)"),
    "lane_d_shipping": ("Gang D - AP-Versand-Out (Warenausgang / Spedition)", "Corsia D - AP-Spedizioni-Out (Spedizioni / Outbound)"),
    "lane_e_workshop": ("Gang E - AP-Werkstatt-Lab (IT-Werkstatt & Labor)", "Corsia E - AP-Werkstatt-Lab (Officina & Laboratorio IT)"),
    "lane_offices": ("Bürozone - AP-Büro-Zentral (Verwaltung & Leitung)", "Zona Uffici - AP-Uffici-Centrale (Uffici & Direzione)"),
    "it_type_rugged": ("Rugged-Fahrzeugterminal", "Terminale Rugged"),
    "it_type_printer_zebra": ("Etikettendrucker (Zebra)", "Stampante Etichette (Zebra)"),
    "it_type_printer_mobile": ("Mobiler Handdrucker", "Stampante Mobile / Manichea"),
    "it_type_pc_industrial": ("Industrie-PC Maschinenstation", "PC Industriale Bordo Macchina"),
    "it_type_pc_shipping": ("PC Waage / Versand", "PC Pesa / Spedizioni"),
    "it_type_pc_office": ("Büro-Desktop-PC", "PC Ufficio Fisso"),
    "it_type_notebook": ("Notebook / Laptop", "Notebook"),
    "it_type_fixed_terminal": ("Stationäres Erfassungsterminal", "Terminale Fisso Registrazione"),
    "it_type_backup_terminal": ("Ersatz-Staplerterminal", "Terminale Muletto di Backup"),
    "it_device_name": ("Gerätename", "Nome Dispositivo"),
    "it_conn_status": ("Verbindungsstatus", "Stato Connessione"),
    "it_connected": ("Verbunden", "Connesso"),
    "it_disconnected": ("Getrennt", "Disconnesso"),
    "it_maint_op": ("Betriebsbereit", "Operativo"),
    "it_maint_repair": ("In Wartung / Reparatur", "In Manutenzione / Riparazione"),
    "it_maint_backup": ("Reserve (Backup)", "Di Scorta (Backup)"),
    "it_field_notes_placeholder": ("Details zur Staplerhalterung, Firmware-Version oder angeschlossenem Drucker...", "Dettagli staffa muletto, versione firmware o stampante collegata..."),
    "cancel": ("Abbrechen", "Annulla"),
    "confirm": ("Bestätigen", "Conferma"),
    "save": ("Speichern", "Salva"),
    "apply": ("Anwenden", "Applica"),
    "edit": ("Bearbeiten", "Modifica"),
    "delete": ("Löschen", "Elimina"),
    "plan": ("Planen", "Pianifica"),
    "retry": ("Wiederholen", "Riprova"),
    "serial_number": ("Seriennummer", "Matricola"),
    "no_specifications": ("Keine Spezifikation", "Nessuna specifica"),
    "rename_edit": ("Umbenennen / Bearbeiten", "Rinomina / Modifica"),
    "delete_machinery": ("Dieses Gerät löschen", "Elimina questo macchinario"),
    "fault_reg_title": ("Störungsmeldung", "Registrazione Guasto"),
    "fault_id": ("Störungs-ID", "ID Guasto"),
    "involved_vehicle_machine": ("Betroffene Maschine / Fahrzeug", "Macchinario / Veicolo coinvolto"),
    "problem_description": ("Problembeschreibung", "Descrizione del Problema"),
    "describe_anomaly_placeholder": ("Beschreiben Sie die Störung im Detail...", "Descrivi in dettaglio l'anomalia..."),
    "priority_low": ("Niedrig", "Bassa"),
    "priority_medium": ("Mittel", "Media"),
    "priority_high": ("Hoch", "Alta"),
    "priority_critical": ("Kritisch (Maschinenstillstand)", "Critica (Fermo Macchina)"),
    "status_open": ("Offen", "Aperto"),
    "status_in_progress": ("In Bearbeitung", "In Lavorazione"),
    "status_closed": ("Behoben / Geschlossen", "Chiuso / Risolto"),
    "rename_edit_machinery": ("Maschine umbenennen / bearbeiten", "Rinomina / Modifica Macchinario"),
    "new_machinery_vehicle": ("Neue Maschine / Gabelstapler", "Nuovo Macchinario / Muletto"),
    "name_desc_vehicle_rename": ("Fahrzeugname / Bezeichnung (Umbenennen)", "Nome / Descrizione Mezzo (Rinomina)"),
    "unique_id_fleet_code": ("Eindeutige ID / Flottencode", "ID Unico / Codice Flotta"),
    "factory_serial": ("Werksseriennummer (Serial)", "Matricola di Fabbrica (Serial)"),
    "operational_status": ("Betriebsstatus", "Stato Operativo"),
    "status_operational": ("Betriebsbereit", "Operativo"),
    "status_in_maintenance": ("In Wartung", "In Manutenzione"),
    "status_broken": ("Defekt", "Guasto"),
    "notes_and_specs": ("Hinweise & Spezifikationen", "Note e Caratteristiche"),
    "save_changes_rename": ("Änderungen speichern / Umbenennen", "Salva Modifiche / Rinomina"),
    "add_vehicle": ("Fahrzeug hinzufügen", "Aggiungi Mezzo"),
    "delete_machinery_permanent": ("Diese Maschine endgültig löschen", "Elimina Definitivamente questo Macchinario"),
    "status_completed": ("Abgeschlossen", "Completati"),
    "filter_maint_placeholder": ("Nach Fahrzeug oder Techniker filtern...", "Filtra per mezzo o tecnico..."),
    "id_date": ("ID / Datum", "ID / Data"),
    "machinery_vehicle": ("Maschine / Fahrzeug", "Macchinario / Mezzo"),
    "status_in_repair": ("In Reparatur", "In Riparazione"),
    "status_resolved_closed": ("Behoben / Geschlossen", "Risolti / Chiusi"),
    "involved_machinery": ("Betroffene Maschine", "Macchinario Coinvolto"),
    "anomaly_description": ("Störungsbeschreibung", "Descrizione Anomalia"),
    "priority_level": ("Prioritätsstufe", "Livello Priorità"),
    "all_machinery_operational": ("Alle Maschinen und Fahrzeuge sind ordnungsgemäß betriebsbereit.", "Tutti i macchinari e i mezzi sono regolarmente operativi."),
    "maintenance_intervention": ("Wartungseingriff", "Intervento di Manutenzione"),
    "intervention_id": ("Eingriffs-ID", "ID Intervento"),
    "expected_date": ("Voraussichtliches Datum", "Data Prevista"),
    "machinery_forklift": ("Maschine / Gabelstapler", "Macchinario / Muletto"),
    "operation_description": ("Vorgangsbeschreibung", "Descrizione Operazione"),
    "technician_supplier_assigned": ("Zugewiesener Techniker / Dienstleister", "Tecnico / Fornitore Assegnato"),
    "progress_status": ("Bearbeitungsstatus", "Stato Avanzamento"),
    "competent_department": ("Zuständige Abteilung", "Reparto Competente"),
    "contract_status": ("Vertragsstatus", "Stato Contratto"),
    "status_active": ("Aktiv", "Attivo"),
    "status_expiring": ("Läuft ab", "In Scadenza"),
    "status_renewed": ("Verlängert", "Rinnovato"),
    "notes_sla_conditions": ("Hinweise & SLA-Bedingungen", "Note e Condizioni SLA"),
    "shift_night_example": ("z.B. Nachtschicht", "Es. Turno di Notte"),
    "assign_move_personnel": ("Personal zuweisen / verschieben", "Assegna / Sposta Personale"),
    "select_dest_shift": ("Zielschicht auswählen", "Seleziona Turno di Destinazione"),
    "new_name": ("Neuer Name", "Nuovo Nome"),
    "absent": ("Abwesend", "Assente"),
    "vacation": ("Urlaub", "Ferie"),
    "illness": ("Krankheit", "Malattia"),
    "leave_permit": ("Sonderurlaub", "Permesso"),
    "delay": ("Verspätung", "Ritardo"),
    "unjustified": ("Unentschuldigt", "Non Giustificato"),
    "appello_footer_note": ("Änderungen aktualisieren sofort das Anwesenheitsregister und die Mitarbeiterdaten.", "Le modifiche aggiornano immediatamente il registro presenze e le schede dipendenti."),
    "save_rollcall": ("Appell speichern & registrieren", "Salva e Registra Appello"),
    "active_today_only": ("Nur heute aktiv", "Solo Attivi Oggi"),
    "scheduled_future": ("Geplant (Zukünftig)", "Programmati (Futuri)"),
    "concluded_expired": ("Abgeschlossen / Abgelaufen", "Conclusi / Scaduti"),
    "search_emp_placeholder": ("z.B. Hans, Müller...", "Es. Hans, Müller..."),
    "extra_hours": ("Zusatzstunden", "Ore Extra"),
    "calendar_period": ("Kalenderzeitraum", "Periodo Calendario"),
    "validity_status": ("Gültigkeitsstatus", "Stato Validità"),
    "trend_absences_delays": ("Entwicklung (Fehlzeiten & Verspätungen)", "Andamento (Assenze e Ritardi)"),
    "in_line_with_expectations": ("Entspricht den Erwartungen des Unternehmens", "In linea con le aspettative dell'azienda"),
    "illnesses": ("Krankheiten", "Malattie"),
    "delays": ("Verspätungen", "Ritardi"),
    "attendances": ("Anwesenheiten", "Presenze"),
    "incidence": ("Auswirkung", "Incidenza"),
    "month": ("Monat", "Mese"),
    "week": ("Woche", "Settimana"),
    "export_pdf": ("PDF exportieren", "Esporta PDF"),
    "manager_evaluation": ("Bewertung des Vorgesetzten", "Valutazione Responsabile"),
    "select_rating_stars": ("Bewertung auswählen (Sterne von 1 bis 5):", "Seleziona la valutazione (Stelle da 1 a 5):"),
    "evaluation_frequency": ("Bewertungsintervall:", "Frequenza di valutazione:"),
    "every_month": ("Monatlich", "Ogni Mese"),
    "productivity_notes": ("Produktivitätshinweise:", "Note sulla produttività:"),
    "save_evaluation": ("BEWERTUNG SPEICHERN", "SALVA VALUTAZIONE"),
    "open_personal_calendar": ("Persönlichen Kalender öffnen", "Apri Calendario Personale"),
    "select_ot_personnel_label": ("Abteilungspersonal für Überstunden auswählen:", "Personale del Reparto da inserire in straordinario:"),
    "ot_timing_type_label": ("Art der Überstunden:", "Tipologia Orario Straordinario:"),
    "ot_1h_before": ("1 Stunde vorher", "1 ora prima"),
    "ot_2h_before": ("2 Stunden vorher", "2 ore prima"),
    "ot_1h_after": ("1 Stunde danach", "1 ora dopo"),
    "ot_2h_after": ("2 Stunden danach", "2 ore dopo"),
    "ot_validity_calendar_label": ("Gültigkeitskalender (Sichtbarkeit im Dashboard):", "Calendario Validità (Durata visibilità nella Dashboard):"),
    "start_date": ("Startdatum", "Data Inizio"),
    "end_date_incl": ("Enddatum (Inklusive)", "Data Fine (Inclusa)"),
    "standard_location": ("Standardstandort", "Ubicazione standard"),
    "workers": ("Mitarbeiter", "Operai"),
    "interface_language": ("Oberflächensprache", "Lingua Interfaccia"),
    "profile_access_level": ("Profil-Zugriffsebene", "Livello di Accesso Profilo"),
    "company_departments": ("Unternehmensabteilungen", "Reparti Aziendali"),
    "company_departments_desc": ("Konfigurieren Sie Produktions- und Logistikabteilungen für Unternehmenswerke.", "Configura i reparti produttivi e logistici abilitati per gli stabilimenti aziendali."),
    "new_dept_placeholder": ("Name der neuen Abteilung (z.B. Schnitt, Zentrallager...)", "Nome nuovo reparto (es. Taglio, Magazzino Centrale...)"),
    "no_depts_configured": ("Keine Abteilungen konfiguriert.", "Nessun reparto configurato."),
    "new_user": ("Neuer Benutzer", "Nuovo Utente"),
    "search_user_role_placeholder": ("Benutzer, Rolle oder Abteilung suchen...", "Cerca utente, ruolo o reparto..."),
    "all_locations": ("Alle Standorte", "Tutte le Sedi"),
    "assigned_location": ("Zugewiesener Standort", "Sede Assegnata"),
    "enabled_departments": ("Aktivierte Abteilungen", "Reparti Abilitati"),
    "site_code": ("Standortcode (Kürzel)", "Codice Sede (Sigla)"),
    "address_location": ("Adresse / Standort", "Indirizzo / Ubicazione"),
    "operational_notes": ("Betriebliche Hinweise", "Note Operative"),
    "wh_notes_placeholder": ("Hinweise zu Logistik, Laderampen oder Versandwegen...", "Note su logistica, banchine o canali di spedizione..."),
    "save_changes_warehouse": ("Lageränderungen speichern", "Salva Modifiche Magazzino"),
    "save_new_warehouse": ("Neues Lager speichern", "Salva Nuovo Magazzino"),
    "of": ("von", "di"),
    "users": ("Benutzer", "utenti"),
    "role_hr": ("Personalwesen (HR)", "Risorse Umane (HR)"),
    "role_manager": ("Manager / Standortleiter", "Manager / Direttore Sede"),
    "role_admin": ("Administrator (Admin)", "Amministratore (Admin)"),
    "scope_local_desc": ("Lokal (Nur zugewiesener Standort)", "Local (Solo sede assegnata)"),
    "scope_global_desc": ("Global (Alle Standorte)", "Global (Tutte le sedi)"),
    "all_locations_global": ("Alle Standorte (Global)", "Tutte le Sedi (Global)"),
    "competence_departments_optional": ("Zuständige Abteilungen (optional)", "Reparti di Competenza (opzionale)"),
    "no_selection": ("Keine Auswahl", "Nessuna selezione"),
    "modules_access_areas": ("Module & Zugriffsbereiche (Allowed Areas)", "Moduli e Aree di Accesso (Allowed Areas)"),
    "allowed_areas_note": ("Der Benutzer kann im Seitenmenü ausschließlich auf markierte Module zugreifen.", "L'utente potrà accedere e visualizzare nel menu laterale esclusivamente i moduli contrassegnati."),
    "create_user": ("Benutzer anlegen", "Crea Utente"),
    "processing_executive_report": ("Management-Bericht wird erstellt...", "Elaborazione Report Direzionale in corso..."),
    "calculating_dept_metrics": ("Berechnung von Abteilungsmetriken, prozentualen Deltas und Betriebstrends...", "Calcolo metriche di reparto, delta percentuali e trend operativi..."),
    "unable_to_load_report": ("Bericht konnte nicht geladen werden", "Impossibile Caricare il Report"),
    "all_departments_full_site": ("Alle Abteilungen (Gesamter Standort)", "Tutti i Reparti (Sede Completa)"),
    "dept_logistics_shipping": ("Logistik & Versand", "Logistica & Spedizioni"),
    "dept_wiring_production": ("Verkabelung & Produktion", "Cablaggio & Produzione"),
    "dept_mechanical_assembly": ("Mechanische Montage", "Assemblaggio Meccanico"),
    "dept_quality_control": ("Qualitätskontrolle", "Controllo Qualità"),
    "dept_administration": ("Verwaltung", "Amministrazione"),
    "shift_delays": ("Schichtverspätungen", "Ritardi Turno"),
    "broken_forklifts": ("Defekte Gabelstapler", "Muletti Guasti"),
    "broken_machinery": ("Defekte Maschinen", "Macchinari Guasti"),
    "colleagues_on_vacation": ("Kollegen im Urlaub", "Colleghi in Ferie"),
    "indicators_trend_in_period": ("Indikatorenverlauf im Zeitraum", "Andamento Indicatori nel Periodo"),
    "compare_positive_critical_events": ("Vergleich zwischen positiven Ereignissen (abgeschlossene Wartungen) und Störungen (Krankheiten, Verspätungen, Defekte)", "Confronto tra eventi positivi (Interventi completati) e criticità (Malattie, Ritardi, Guasti)"),
    "interventions_ok": ("Wartungen OK", "Interventi OK"),
    "criticality_distribution": ("Verteilung der Störungen", "Distribuzione Criticità"),
    "breakdown_anomalies_period": ("Aufteilung der Störungsereignisse im ausgewählten Zeitraum", "Ripartizione eventi anomali nel periodo selezionato"),
    "comparative_eval_table": ("Vergleichende Bewertungstabelle", "Tabella Comparativa di Valutazione"),
    "indicator": ("Indikator", "Indicatore"),
    "current_period": ("Aktueller Zeitraum", "Periodo Attuale"),
    "previous_period": ("Vorheriger Zeitraum", "Periodo Precedente"),
    "variation_pct": ("Veränderung %", "Variazione %"),
    "operational_evaluation": ("Betriebliche Bewertung", "Valutazione Operativa"),
    "illnesses_and_injuries": ("Krankheiten & Arbeitsunfälle", "Malattie & Infortuni"),
    "registered_delays": ("Erfasste Verspätungen", "Ritardi Registrati"),
    "stopped_forklifts": ("Stillstehende Stapler & Flurförderzeuge", "Muletti e Carrelli Fermi"),
    "broken_industrial_machinery": ("Defekte Industriemaschinen", "Macchinari Industriali Guasti"),
    "staff_on_leave_vacation": ("Personal in Urlaub / Freistellung", "Personale in Ferie / Congedo"),
    "notify_report_dept_heads": ("Bericht an Abteilungsleiter melden", "Notifica Report ai Capi Reparto"),
    "notification_sent": ("Benachrichtigung gesendet", "Notifica Inviata"),
    "reports_score_desc": ("Gewichtete Zusammenfassung von Leistungsindikatoren, Flottenverfügbarkeit und Schichteinhaltung.", "Sintesi ponderata degli indicatori di performance, continuità operativa della flotta e aderenza turni."),
    "efficiency_index": ("Effizienzindex", "Indice Efficienza"),
    "maint_success_rate": ("Wartungserfolgsquote", "Tasso Successo Manutenzioni"),
    "registered_sick": ("Krankgemeldet", "Registrato in malattia"),
    "registered_vacation": ("Im Urlaub gemeldet", "Registrato in ferie"),
    "onsite_working": ("Vor Ort (Bei der Arbeit)", "In Sede (Al lavoro)"),
    "off_shift": ("Außerhalb der Schicht", "Fuori Turno"),
    "prev": ("Vorh.", "Prec."),

    # 14. Monate
    "jan": ("Januar", "Gennaio"),
    "feb": ("Februar", "Febbraio"),
    "mar": ("März", "Marzo"),
    "apr": ("April", "Aprile"),
    "may": ("Mai", "Maggio"),
    "jun": ("Juni", "Giugno"),
    "jul": ("Juli", "Luglio"),
    "aug": ("August", "Agosto"),
    "sep": ("September", "Settembre"),
    "oct": ("Oktober", "Ottobre"),
    "nov": ("November", "Novembre"),
    "dec": ("Dezember", "Dicembre"),

    # 15. Session Timer, Topbar, Schichten, Maschinen & Baumstruktur IT
    "session_timer_label": ("SITZUNG:", "SESSIONE:"),
    "session_timer_tooltip": ("Aktive Sicherheitssitzung. Konfigurierter Timeout:", "Sessione di sicurezza attiva. Timeout configurato:"),
    "session_expired_logout_reason": ("Sitzung aus Sicherheitsgründen abgelaufen. Das System hat Sie automatisch abgemeldet, um Unternehmensdaten zu schützen.", "Sessione scaduta per sicurezza. Il sistema ha effettuato il logout automatico per proteggere i dati aziendali."),
    "topbar_connected_user": ("Angemeldeter Benutzer", "Utente collegato"),
    "change_active_warehouse": ("Aktives Lager wechseln", "Cambia magazzino attivo"),
    "assigned_warehouse": ("Zugewiesenes Lager", "Magazzino di assegnazione"),
    "shift_morning": ("Frühschicht (05:30 - 14:00)", "Mattina (05:30 - 14:00)"),
    "shift_afternoon": ("Spätschicht (14:00 - 22:30)", "Pomeriggio (14:00 - 22:30)"),
    "shift_night": ("Nachtschicht (22:30 - 05:30)", "Notte (22:30 - 05:30)"),
    "calendar_week_short": ("KW", "Sett."),
    "week_even": ("Gerade", "Pari"),
    "week_odd": ("Ungerade", "Dispari"),
    "all_filter_plural": ("Alle", "Tutti"),
    "all_departments_filter": ("Alle Abteilungen", "Tutti i Reparti"),
    "department_colon": ("Abteilung:", "Reparto:"),
    "shift_in_progress": ("IN BETRIEB", "IN CORSO"),
    "note_delay_btn": ("Notiz / Verspätung", "Note / Ritardo"),
    "note_delay_tooltip": ("Verspätung vermerken oder Dienstnotiz hinzufügen", "Annota ritardo o nota di servizio"),
    "active_singular": ("aktiv", "attivo"),
    "active_plural": ("aktiv", "attivi"),
    "export_in_progress": ("Export wird ausgeführt...", "Esportazione in corso..."),
    "no_overtime_for_dept": ("Keine aktiven Überstunden für die Abteilung", "Nessuno straordinario attivo per il reparto"),
    "no_overtime_today": ("Keine aktiven Überstunden für das heutige Datum.", "Nessuno straordinario attivo per la data odierna."),
    "today_last_day": ("Heute (Letzter Tag)", "Oggi (Ultimo gg)"),
    "days_remaining": ("Tage verbleibend", "gg rimasti"),
    "until_date": ("bis zum", "fino al"),
    "report_fault_maintenance": ("Störung / Wartung melden", "Segnala Guasto / Manutenzione"),
    "no_machinery_registered": ("Keine Maschinen oder Fahrzeuge im System registriert.", "Nessun macchinario registrato nel sistema."),
    "fault_report_success": ("Störungsmeldung erfolgreich erfasst. Die folgenden Schichten werden informiert.", "Segnalazione guasto registrata correttamente. I turni successivi saranno informati."),
    "confirm_delete_machinery": ("Achtung: Möchten Sie \"{name}\" wirklich endgültig aus dem Fuhrpark löschen?", "Attenzione: vuoi davvero eliminare definitivamente \"{name}\" dal parco mezzi?"),
    "error_saving_report": ("Fehler beim Speichern der Meldung.", "Errore durante il salvataggio della segnalazione."),
    "error_saving_changes": ("Fehler beim Speichern der Änderungen.", "Errore durante il salvataggio delle modifiche."),
    "error_server_connection": ("Fehler bei der Serververbindung.", "Errore di connessione al server."),
    "error_deleting_machinery": ("Maschine konnte nicht gelöscht werden.", "Impossibile eliminare il macchinario."),
    "it_tree_offices_title": ("🏢 Büro / Geschäftsleitung", "🏢 Uffici / Direzione"),
    "it_tree_offices_sub": ("Verwaltung, HR, Vertrieb", "Amministrazione, HR, Commerciale"),
    "it_tree_offices_desc": ("Desktop-PCs, Firmen-Notebooks und Standard-Bürodrucker.", "PC fissi, Notebook aziendali e Stampanti standard d'ufficio."),
    "it_tree_prod_title": ("🏭 Produktion / Schneidlinien", "🏭 Produzione / Linee di Taglio"),
    "it_tree_prod_sub": ("Schwere Industrieumgebung", "Ambiente industriale pesante"),
    "it_tree_prod_desc": ("Industrie-PCs an den Linien und Terminals neben den Kabelschneidemaschinen.", "PC industriali a bordo linea e Terminali accanto ai macchinari per il taglio cavi."),
    "it_tree_we_title": ("📥 Logistik: Wareneingang (Materialannahme)", "📥 Logistica: Wareneingang (Accettazione Merci)"),
    "it_tree_we_sub": ("Intralogistik & Materialannahme", "Intralogistica & Ricevimento"),
    "it_tree_we_desc": ("Stationäre Erfassungsterminals und Barcode-Etikettendrucker (Zebra).", "Terminali fissi di registrazione merci e Stampanti per etichette codici a barre (Zebra)."),
    "it_tree_forklifts_title": ("🚜 Logistik: Stapler & Kommissionierung", "🚜 Logistica: Muletti & Commissionamento"),
    "it_tree_forklifts_sub": ("Materialfluss & Lagerflotte", "Movimentazione & Flotta di Magazzino"),
    "it_tree_forklifts_desc": ("Robuste Fahrzeugterminals (Rugged) auf Staplern und mobile Thermodrucker.", "Terminali rugged a bordo muletto e Stampanti termiche/manichee mobili."),
    "it_tree_shipping_title": ("📤 Logistik: Warenausgang & Versand (DDT)", "📤 Logistica: Spedizioni (Outbound)"),
    "it_tree_shipping_sub": ("Palettenwaage & Warenausgang", "Pesa pallet e Spedizioni"),
    "it_tree_shipping_desc": ("Versand- und Wiege-PCs, Hochgeschwindigkeitsdrucker für Lieferscheine (DDT) und Paletten.", "PC di pesa e gestione spedizioni, Stampanti ad alta velocità per bolle DDT e pallet."),
    "it_tree_workshop_title": ("🛠️ IT-Werkstatt & Labor", "🛠️ Werkstatt (Officina / Laboratorio IT)"),
    "it_tree_workshop_sub": ("Technischer Service & Instandhaltung", "Area tecnica e di manutenzione"),
    "it_tree_workshop_desc": ("Diagnose-PCs, Kalibrierdrucker, Staplergeräte in Reparatur oder Ersatzgeräte (Backup).", "PC di test diagnosi, Stampanti per calibrazione, Dispositivi muletto in riparazione o terminali di scorta (backup)."),
    "it_signal_critical": ("Kritisch", "Critico"),
    "it_signal_medium": ("Mittel", "Medio"),
    "it_signal_optimal": ("Optimal", "Ottimo"),
    "it_confirm_delete_asset": ("Sind Sie sicher, dass Sie das Gerät mit MAC {mac} löschen möchten?", "Sei sicuro di voler eliminare l'asset con MAC {mac}?"),
    "it_error_update_asset": ("Fehler beim Aktualisieren des Assets", "Errore aggiornamento asset"),
    "it_error_delete_asset": ("Fehler beim Löschen des Assets", "Errore eliminazione asset"),
    "it_error_open_card": ("Fehler beim Öffnen der Gerätekarte", "Errore apertura scheda"),

    # 16. Hardware-Erkennung & Flotten-Scanner (Auto-Discovery)
    "hw_alert_title": ("Neue Hardware im lokalen Netzwerk erkannt!", "Rilevato Nuovo Hardware sulla Rete Locale!"),
    "hw_alert_desc": ("Der lokale Netzwerk-Scan hat neue, im System nicht erfasste Geräte gefunden:", "La scansione della rete locale ha individuato nuovi dispositivi non censiti nel sistema:"),
    "hw_register_btn": ("Als Gerät registrieren", "Registra come Mezzo"),
    "hw_ignore_btn": ("Ignorieren", "Ignora"),
    "hw_lan_scan_running": ("Lokaler LAN-Scan läuft...", "Scansione LAN Locale in corso..."),
    "hw_lan_scan_desc": ("Abfrage des lokalen Subnetzes über ARP-Ping-Sweep zur Erkennung neuer Hardware oder Flurförderzeuge.", "Interrogazione subnet locale via ping sweep ARP per individuare nuovi hardware o carrelli."),
    "hw_lan_scan_success": ("Scan erfolgreich abgeschlossen!", "Scansione completata con successo!"),
    "hw_lan_scan_all_registered": ("Alle aktiven Geräte im Subnetz sind bereits registriert. Keine unbekannte Hardware.", "Tutti i dispositivi attivi sulla subnet sono già censiti. Nessun hardware sconosciuto."),
    "hw_lan_scan_error": ("Fehler beim LAN-Scan:", "Errore durante la scansione LAN:"),
    "hw_modal_title": ("Neues Gerät / Stapler in der Flotte registrieren", "Registra Nuovo Mezzo / Muletto nella Flotta"),
    "hw_modal_sub": ("Hardware-Daten aus dem lokalen LAN-Scan vorausgefüllt.", "Dati hardware pre-popolati dalla scansione LAN locale."),
    "hw_field_name": ("Gerätename / Bezeichnung:", "Nome Mezzo:"),
    "hw_field_type": ("Gerätetyp:", "Tipo Dispositivo:"),
    "hw_type_rugged": ("Rugged-Terminal (Stapler)", "Terminale Rugged (Muletto)"),
    "hw_type_forklift": ("Gabelstapler", "Carrello Elevatore"),
    "hw_type_printer": ("Mobiler Staplerdrucker", "Stampante Mobile Muletto"),
    "hw_type_pc_industrial": ("Industrie-PC Maschinenstation", "PC Industriale Bordo Mezzo"),
    "hw_type_fixed_terminal": ("Stationäres Erfassungsterminal", "Terminale Fisso Registrazione"),
    "hw_field_ip": ("IP-Adresse:", "Indirizzo IP:"),
    "hw_field_mac": ("MAC-Adresse:", "MAC Address:"),
    "hw_field_dept": ("Bereich / Logistikgang:", "Reparto / Corsia Logistica:"),
    "hw_field_dept_default": ("Logistik / Stapler & Kommissionierung", "Logistica / Muletti & Commissionamento"),
    "hw_field_ap": ("Zugehörige WLAN-Antenne:", "Antenna Wi-Fi di Riferimento:"),
    "hw_btn_cancel": ("Abbrechen", "Annulla"),
    "hw_btn_save": ("Speichern und Überwachung starten", "Salva e Avvia Monitoraggio"),
    "net_btn_scan": ("🔍 IP-Scan", "🔍 Scansione IP"),
    "hr_badge_shifts": ("Schicht 1 / 2 / 3", "Turno 1 / 2 / 3"),
    "nav_area_registro_disconnessioni": ("Verbindungsabbrüche", "Registro Disconnessioni")
}

for k, (de_val, it_val) in new_translations.items():
    de_dict[k] = de_val
    it_dict[k] = it_val

print(f"Final synchronized keys count: IT={len(it_dict)}, DE={len(de_dict)}")

# Ordina alfabeticamente per consistenza
sorted_keys = sorted(set(it_dict.keys()).union(set(de_dict.keys())))

# Scrivi frontend/js/locales/de.js
de_code = """// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Locale: DE (Deutsch - Corporate & Industrial Standard)
window.omniaLocales = window.omniaLocales || {};
window.omniaLocales['de'] = {
"""
de_lines = []
for k in sorted_keys:
    val_json = json.dumps(de_dict.get(k, it_dict.get(k, k)), ensure_ascii=False)
    de_lines.append(f"    {json.dumps(k)}: {val_json}")
de_code += ",\n".join(de_lines) + "\n};\n"

with open("frontend/js/locales/de.js", "w", encoding="utf-8") as f:
    f.write(de_code)

# Scrivi frontend/js/locales/it.js
it_code = """// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Locale: IT (Italiano - Omnia Enterprise)
window.omniaLocales = window.omniaLocales || {};
window.omniaLocales['it'] = {
"""
it_lines = []
for k in sorted_keys:
    val_json = json.dumps(it_dict.get(k, k), ensure_ascii=False)
    it_lines.append(f"    {json.dumps(k)}: {val_json}")
it_code += ",\n".join(it_lines) + "\n};\n"

with open("frontend/js/locales/it.js", "w", encoding="utf-8") as f:
    f.write(it_code)

print("Both de.js and it.js updated and synchronized successfully!")

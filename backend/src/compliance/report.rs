// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The compliance PDF (shared typst template, `pdf_render`) in the five languages. The words
//! "compliant" or "certified" never appear: each row says "evidence found", "evidence missing"
//! or "not verified", the last two in red, under a notice that the document is not a
//! certification. Texts here mirror `compliance.*` in frontend/js/locales/.

use super::evidence::{self, Evidence, State};
use super::frameworks::{clause_state, Framework};
use crate::pdf_render::{times, Cell, Column, Empty, Metric, Part, Report, Section};
use serde_json::Value;

pub const LANGS: [&str; 5] = ["it", "de", "en", "fr", "es"];
const RED: &str = "#dc2626";
const GREEN: &str = "#16a34a";
/// Open vulnerabilities listed in the ACN pack at most.
pub const ACN_FINDINGS: usize = 40;

type T = [&'static str; 5];

pub fn lang_index(lang: &str) -> usize {
    LANGS.iter().position(|l| *l == lang).unwrap_or(0)
}

fn tr(lang: usize, texts: &T) -> &'static str {
    texts[lang.min(4)]
}

pub fn title(framework: &str) -> &'static T {
    match framework {
        "nis2" => &["Evidenze NIS2 (D.Lgs. 138/2024)", "NIS2-Nachweise (D.Lgs. 138/2024)", "NIS2 evidence (D.Lgs. 138/2024)", "Preuves NIS2 (D.Lgs. 138/2024)", "Evidencias NIS2 (D.Lgs. 138/2024)"],
        "gdpr" => &["Evidenze GDPR (art. 32-33)", "DSGVO-Nachweise (Art. 32-33)", "GDPR evidence (Art. 32-33)", "Preuves RGPD (art. 32-33)", "Evidencias RGPD (art. 32-33)"],
        "iso27001" => &["Evidenze ISO/IEC 27001:2022", "Nachweise ISO/IEC 27001:2022", "ISO/IEC 27001:2022 evidence", "Preuves ISO/IEC 27001:2022", "Evidencias ISO/IEC 27001:2022"],
        _ => &["Pacchetto per l'ispezione ACN", "ACN-Prüfungspaket", "ACN inspection pack", "Dossier d'inspection ACN", "Paquete para la inspección ACN"],
    }
}

const NOTICE: T = [
    "Questo documento elenca le evidenze presenti in Omnia. Non è una certificazione e non attesta la conformità: la valutazione spetta all'organizzazione e ai suoi consulenti. Le misure senza evidenza sono in rosso.",
    "Dieses Dokument listet die in Omnia vorhandenen Nachweise auf. Es ist keine Zertifizierung und bestätigt keine Konformität: Die Bewertung obliegt der Organisation und ihren Beratern. Maßnahmen ohne Nachweis sind rot markiert.",
    "This document lists the evidence held in Omnia. It is not a certification and does not state conformity: the assessment belongs to the organisation and its advisers. Measures without evidence are shown in red.",
    "Ce document énumère les preuves présentes dans Omnia. Ce n'est pas une certification et il n'atteste aucune conformité : l'évaluation revient à l'organisation et à ses conseillers. Les mesures sans preuve sont en rouge.",
    "Este documento enumera las evidencias presentes en Omnia. No es una certificación ni acredita la conformidad: la evaluación corresponde a la organización y a sus asesores. Las medidas sin evidencia aparecen en rojo.",
];

pub fn state_label(state: State) -> &'static T {
    match state {
        State::Found => &["EVIDENZA PRESENTE", "NACHWEIS VORHANDEN", "EVIDENCE FOUND", "PREUVE PRÉSENTE", "EVIDENCIA PRESENTE"],
        State::Missing => &["EVIDENZA MANCANTE", "NACHWEIS FEHLT", "EVIDENCE MISSING", "PREUVE MANQUANTE", "EVIDENCIA AUSENTE"],
        State::NotVerified => &["NON VERIFICATO", "NICHT GEPRÜFT", "NOT VERIFIED", "NON VÉRIFIÉ", "NO VERIFICADO"],
    }
}

pub fn measure(key: &str) -> &'static T {
    match key {
        "incident_handling" => &["Gestione degli incidenti", "Behandlung von Sicherheitsvorfällen", "Incident handling", "Gestion des incidents", "Gestión de incidentes"],
        "continuity_backup" => &["Continuità operativa e backup", "Betriebskontinuität und Datensicherung", "Business continuity and backup", "Continuité des activités et sauvegardes", "Continuidad de negocio y copias de seguridad"],
        "vulnerability_handling" => &["Gestione delle vulnerabilità", "Umgang mit Schwachstellen", "Vulnerability handling", "Gestion des vulnérabilités", "Gestión de vulnerabilidades"],
        "asset_management" => &["Inventario degli asset", "Inventar der Assets", "Asset inventory", "Inventaire des actifs", "Inventario de activos"],
        "mfa" => &["Autenticazione a più fattori (Admin)", "Mehr-Faktor-Authentifizierung (Admins)", "Multi-factor authentication (Admins)", "Authentification multifacteur (Admin)", "Autenticación multifactor (Admin)"],
        "confidentiality_integrity" => &["Riservatezza e integrità dei sistemi", "Vertraulichkeit und Integrität der Systeme", "Confidentiality and integrity of systems", "Confidentialité et intégrité des systèmes", "Confidencialidad e integridad de los sistemas"],
        "restore_availability" => &["Ripristino tempestivo dei dati", "Rasche Wiederherstellung der Daten", "Timely restore of data", "Rétablissement rapide des données", "Restablecimiento rápido de los datos"],
        "regular_testing" => &["Verifica regolare delle misure", "Regelmäßige Überprüfung der Maßnahmen", "Regular testing of measures", "Tests réguliers des mesures", "Pruebas periódicas de las medidas"],
        "supply_chain" => &["Sicurezza della catena di approvvigionamento (fornitori)", "Sicherheit der Lieferkette (Lieferanten)", "Supply-chain security (suppliers)", "Sécurité de la chaîne d'approvisionnement (fournisseurs)", "Seguridad de la cadena de suministro (proveedores)"],
        "breach_notification" => &["Preparazione alla notifica delle violazioni", "Vorbereitung der Meldung von Verletzungen", "Breach notification readiness", "Préparation à la notification des violations", "Preparación para notificar violaciones"],
        _ => &["Registro delle operazioni", "Protokollierung der Vorgänge", "Operations log", "Journal des opérations", "Registro de operaciones"],
    }
}

pub fn evidence_name(id: &str) -> &'static T {
    match id {
        evidence::ADMIN_2FA => &["2FA degli Admin", "2FA der Admins", "Admin 2FA", "2FA des Admin", "2FA de los Admin"],
        evidence::BACKUP => &["Ultimo backup", "Letzte Sicherung", "Last backup", "Dernière sauvegarde", "Última copia"],
        evidence::RESTORE_TEST => &["Ultimo test di ripristino", "Letzter Wiederherstellungstest", "Last restore test", "Dernier test de restauration", "Última prueba de restauración"],
        evidence::INVENTORY => &["Inventario", "Inventar", "Inventory", "Inventaire", "Inventario"],
        evidence::VULNERABILITIES => &["Vulnerabilità aperte", "Offene Schwachstellen", "Open vulnerabilities", "Vulnérabilités ouvertes", "Vulnerabilidades abiertas"],
        evidence::SUPPLIERS => &["Registro dei fornitori", "Lieferantenverzeichnis", "Supplier register", "Registre des fournisseurs", "Registro de proveedores"],
        evidence::OPERATIONS_LOG => &["Registro operazioni", "Aktionsprotokoll", "Operations log", "Journal des opérations", "Registro de operaciones"],
        evidence::CLOUD => &["Account cloud", "Cloud-Konten", "Cloud accounts", "Comptes cloud", "Cuentas en la nube"],
        _ => &["Piano di risposta agli incidenti", "Incident-Response-Plan", "Incident response plan", "Plan de réponse aux incidents", "Plan de respuesta a incidentes"],
    }
}

const NEVER: T = ["mai", "nie", "never", "jamais", "nunca"];
const YES: T = ["sì", "ja", "yes", "oui", "sí"];
const NO: T = ["no", "nein", "no", "non", "no"];
const PASSED: T = ["riuscito", "erfolgreich", "passed", "réussi", "correcto"];
const FAILED: T = ["fallito", "fehlgeschlagen", "failed", "échoué", "fallido"];
const NOT_RUN: T = [
    "Controllo non eseguito: dati non leggibili",
    "Prüfung nicht ausgeführt: Daten nicht lesbar",
    "Check not run: data not readable",
    "Contrôle non effectué : données illisibles",
    "Comprobación no realizada: datos no legibles",
];

fn date(lang: usize, value: &Value) -> String {
    value
        .as_f64()
        .and_then(|secs| chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0))
        .map(|t| t.with_timezone(&chrono::Local).format("%d/%m/%Y").to_string())
        .unwrap_or_else(|| tr(lang, &NEVER).to_string())
}

fn fill(template: &str, pairs: &[(&str, String)]) -> String {
    pairs.iter().fold(template.to_string(), |text, (k, v)| text.replace(&format!("{{{k}}}"), v))
}

fn num(v: &Value) -> String {
    v.as_f64().map(|n| format!("{}", n as i64)).unwrap_or_else(|| "0".into())
}

/// One line describing an evidence item from its facts.
pub fn detail(lang: usize, e: &Evidence) -> String {
    if e.state == State::NotVerified {
        return tr(lang, &NOT_RUN).to_string();
    }
    let f = |k: &str| e.facts.get(k).cloned().unwrap_or(Value::Null);
    match e.id {
        evidence::ADMIN_2FA => fill(
            tr(lang, &["{with}/{admins} account Admin con 2FA attiva; 2FA obbligatoria per gli Admin: {policy}", "{with}/{admins} Admin-Konten mit aktiver 2FA; 2FA-Pflicht für Admins: {policy}", "{with}/{admins} Admin accounts with 2FA enabled; 2FA required for Admins: {policy}", "{with}/{admins} comptes Admin avec 2FA active ; 2FA obligatoire pour les Admin : {policy}", "{with}/{admins} cuentas Admin con 2FA activa; 2FA obligatoria para Admin: {policy}"]),
            &[("with", num(&f("with_2fa"))), ("admins", num(&f("admins"))), ("policy", tr(lang, if f("policy_required") == Value::Bool(true) { &YES } else { &NO }).into())],
        ),
        evidence::BACKUP if f("last_at").is_null() => tr(lang, &["Nessun backup trovato", "Keine Sicherung gefunden", "No backup found", "Aucune sauvegarde trouvée", "No se encontró ninguna copia"]).into(),
        evidence::BACKUP => fill(
            tr(lang, &["Ultimo backup: {date} ({age} giorni fa; al massimo {max})", "Letzte Sicherung: {date} (vor {age} Tagen; höchstens {max})", "Last backup: {date} ({age} days ago; at most {max})", "Dernière sauvegarde : {date} (il y a {age} jours ; au plus {max})", "Última copia: {date} (hace {age} días; máximo {max})"]),
            &[("date", date(lang, &f("last_at"))), ("age", num(&f("age_days"))), ("max", num(&f("max_age_days")))],
        ),
        evidence::RESTORE_TEST if f("last_at").is_null() => tr(lang, &["Nessun test di ripristino registrato", "Kein Wiederherstellungstest aufgezeichnet", "No restore test recorded", "Aucun test de restauration enregistré", "Ninguna prueba de restauración registrada"]).into(),
        evidence::RESTORE_TEST => fill(
            tr(lang, &["Ultimo test di ripristino: {date}, {result} (valido {max} giorni)", "Letzter Wiederherstellungstest: {date}, {result} (gültig {max} Tage)", "Last restore test: {date}, {result} (valid for {max} days)", "Dernier test de restauration : {date}, {result} (valable {max} jours)", "Última prueba de restauración: {date}, {result} (válida {max} días)"]),
            &[("date", date(lang, &f("last_at"))), ("result", tr(lang, if f("ok") == Value::Bool(true) { &PASSED } else { &FAILED }).into()), ("max", num(&f("max_age_days")))],
        ),
        evidence::INVENTORY => fill(
            tr(lang, &["{devices} dispositivi in inventario, {snmp} dispositivi SNMP, {agents} agent endpoint", "{devices} Geräte im Inventar, {snmp} SNMP-Geräte, {agents} Endpoint-Agenten", "{devices} devices in the inventory, {snmp} SNMP devices, {agents} endpoint agents", "{devices} appareils à l'inventaire, {snmp} appareils SNMP, {agents} agents endpoint", "{devices} dispositivos en el inventario, {snmp} dispositivos SNMP, {agents} agentes endpoint"]),
            &[("devices", num(&f("devices"))), ("snmp", num(&f("snmp_devices"))), ("agents", num(&f("endpoint_agents")))],
        ),
        evidence::VULNERABILITIES if f("enabled") != Value::Bool(true) => tr(lang, &["Download degli elenchi di vulnerabilità non attivo", "Download der Schwachstellenlisten nicht aktiviert", "Vulnerability list downloads not enabled", "Téléchargement des listes de vulnérabilités non activé", "Descarga de las listas de vulnerabilidades no activada"]).into(),
        evidence::VULNERABILITIES => fill(
            tr(lang, &["Elenchi aggiornati: {date}; {assets} dispositivi controllati; {open} vulnerabilità aperte ({kev} già sfruttate, {critical} critiche); {unknown} elementi non identificati", "Listen aktualisiert: {date}; {assets} Geräte geprüft; {open} offene Schwachstellen ({kev} bereits ausgenutzt, {critical} kritisch); {unknown} Elemente nicht erkannt", "Lists updated: {date}; {assets} devices checked; {open} open vulnerabilities ({kev} already exploited, {critical} critical); {unknown} items not identified", "Listes mises à jour : {date} ; {assets} appareils contrôlés ; {open} vulnérabilités ouvertes ({kev} déjà exploitées, {critical} critiques) ; {unknown} éléments non identifiés", "Listas actualizadas: {date}; {assets} dispositivos comprobados; {open} vulnerabilidades abiertas ({kev} ya explotadas, {critical} críticas); {unknown} elementos no identificados"]),
            &[("date", date(lang, &f("lists_updated_at"))), ("assets", num(&f("assets_checked"))), ("open", num(&f("open_findings"))), ("kev", num(&f("kev"))), ("critical", num(&f("critical"))), ("unknown", num(&f("not_identified")))],
        ),
        evidence::OPERATIONS_LOG => fill(
            tr(lang, &["{entries} voci nel registro operazioni negli ultimi {days} giorni; registro di sicurezza aggiornato: {date}", "{entries} Einträge im Aktionsprotokoll in den letzten {days} Tagen; Sicherheitsprotokoll aktualisiert: {date}", "{entries} entries in the operations log in the last {days} days; security audit log updated: {date}", "{entries} entrées dans le journal des opérations sur les {days} derniers jours ; journal de sécurité mis à jour : {date}", "{entries} entradas en el registro de operaciones en los últimos {days} días; registro de seguridad actualizado: {date}"]),
            &[("entries", num(&f("entries"))), ("days", num(&f("window_days"))), ("date", date(lang, &f("audit_log_at")))],
        ),
        evidence::SUPPLIERS if f("suppliers") == Value::from(0) => tr(lang, &["Nessun fornitore nel registro", "Keine Lieferanten im Verzeichnis", "No supplier in the register", "Aucun fournisseur dans le registre", "Ningún proveedor en el registro"]).into(),
        evidence::SUPPLIERS => fill(
            tr(lang, &["{n} fornitori; {high} a rischio alto o critico; {overdue} con revisione scaduta; {unassessed} mai valutati; {clauses} clausole contrattuali mancanti", "{n} Lieferanten; {high} mit hohem oder kritischem Risiko; {overdue} mit überfälliger Überprüfung; {unassessed} nie bewertet; {clauses} fehlende Vertragsklauseln", "{n} suppliers; {high} at high or critical risk; {overdue} past their review date; {unassessed} never assessed; {clauses} contract clauses missing", "{n} fournisseurs ; {high} à risque élevé ou critique ; {overdue} avec revue en retard ; {unassessed} jamais évalués ; {clauses} clauses contractuelles manquantes", "{n} proveedores; {high} con riesgo alto o crítico; {overdue} con revisión vencida; {unassessed} nunca evaluados; {clauses} cláusulas contractuales ausentes"]),
            &[("n", num(&f("suppliers"))), ("high", num(&f("high_risk"))), ("overdue", num(&f("review_overdue"))), ("unassessed", num(&f("not_assessed"))), ("clauses", num(&f("missing_clauses")))],
        ),
        evidence::CLOUD if f("accounts") == Value::from(0) => tr(lang, &["Nessun account cloud configurato", "Kein Cloud-Konto eingerichtet", "No cloud account configured", "Aucun compte cloud configuré", "Ninguna cuenta en la nube configurada"]).into(),
        evidence::CLOUD => fill(
            tr(lang, &["{n} account cloud, {synced} letti negli ultimi {days} giorni; problemi aperti: {critical} critici, {high} alti, {medium} medi, {low} bassi; {nc} elementi non verificati", "{n} Cloud-Konten, {synced} in den letzten {days} Tagen gelesen; offene Befunde: {critical} kritisch, {high} hoch, {medium} mittel, {low} niedrig; {nc} Punkte nicht geprüft", "{n} cloud accounts, {synced} read in the last {days} days; open findings: {critical} critical, {high} high, {medium} medium, {low} low; {nc} items not checked", "{n} comptes cloud, {synced} lus au cours des {days} derniers jours ; constats ouverts : {critical} critiques, {high} élevés, {medium} moyens, {low} faibles ; {nc} éléments non vérifiés", "{n} cuentas en la nube, {synced} leídas en los últimos {days} días; hallazgos abiertos: {critical} críticos, {high} altos, {medium} medios, {low} bajos; {nc} elementos no comprobados"]),
            &[("n", num(&f("accounts"))), ("synced", num(&f("synced"))), ("days", num(&f("max_age_days"))), ("critical", num(&f("open_critical"))), ("high", num(&f("open_high"))), ("medium", num(&f("open_medium"))), ("low", num(&f("open_low"))), ("nc", num(&f("not_checked")))],
        ),
        _ if f("chars") == Value::from(0) => tr(lang, &["Piano di risposta agli incidenti non compilato", "Kein Incident-Response-Plan hinterlegt", "No incident response plan written", "Aucun plan de réponse aux incidents rédigé", "No hay plan de respuesta a incidentes"]).into(),
        _ => fill(
            tr(lang, &["Piano di risposta agli incidenti: {chars} caratteri, aggiornato il {date}", "Incident-Response-Plan: {chars} Zeichen, aktualisiert am {date}", "Incident response plan: {chars} characters, updated {date}", "Plan de réponse aux incidents : {chars} caractères, mis à jour le {date}", "Plan de respuesta a incidentes: {chars} caracteres, actualizado el {date}"]),
            &[("chars", num(&f("chars"))), ("date", date(lang, &f("updated_at")))],
        ),
    }
}

/// The name of a cloud rule (`cloud::model::RULE_IDS`), as `cloud.rule.<id>` in the UI.
pub fn cloud_rule(rule_id: &str) -> &'static T {
    match rule_id {
        "mgmt_port_open" => &["Porte di gestione aperte a tutta Internet", "Verwaltungsports für das ganze Internet offen", "Management ports open to the whole Internet", "Ports d'administration ouverts à tout Internet", "Puertos de administración abiertos a todo Internet"],
        "no_firewall" => &["Macchina con IP pubblico senza firewall", "Maschine mit öffentlicher IP ohne Firewall", "Machine with a public IP and no firewall", "Machine avec IP publique sans pare-feu", "Máquina con IP pública sin cortafuegos"],
        "bucket_public" => &["Bucket di storage pubblico", "Öffentlicher Storage-Bucket", "Public storage bucket", "Bucket de stockage public", "Bucket de almacenamiento público"],
        "snapshot_public" => &["Snapshot pubblico", "Öffentlicher Snapshot", "Public snapshot", "Instantané public", "Instantánea pública"],
        "database_public" => &["Database raggiungibile da Internet", "Datenbank aus dem Internet erreichbar", "Database reachable from the Internet", "Base de données accessible depuis Internet", "Base de datos accesible desde Internet"],
        "root_no_mfa" => &["Account root senza MFA", "Root-Konto ohne MFA", "Root account without MFA", "Compte root sans MFA", "Cuenta root sin MFA"],
        "root_access_keys" => &["Chiavi di accesso sull'account root", "Zugriffsschlüssel am Root-Konto", "Access keys on the root account", "Clés d'accès sur le compte root", "Claves de acceso en la cuenta root"],
        "key_old" => &["Chiave di accesso più vecchia di 90 giorni", "Zugriffsschlüssel älter als 90 Tage", "Access key older than 90 days", "Clé d'accès de plus de 90 jours", "Clave de acceso de más de 90 días"],
        "key_unused" => &["Chiave di accesso inutilizzata", "Unbenutzter Zugriffsschlüssel", "Unused access key", "Clé d'accès inutilisée", "Clave de acceso sin usar"],
        "disk_unencrypted" => &["Disco o snapshot non cifrato", "Unverschlüsselte Festplatte oder Snapshot", "Unencrypted disk or snapshot", "Disque ou instantané non chiffré", "Disco o instantánea sin cifrar"],
        "database_unencrypted" => &["Database non cifrato", "Unverschlüsselte Datenbank", "Unencrypted database", "Base de données non chiffrée", "Base de datos sin cifrar"],
        "audit_log_off" => &["Registro di audit non attivo", "Audit-Protokoll nicht aktiv", "Audit logging not enabled", "Journal d'audit non activé", "Registro de auditoría no activado"],
        _ => &["Macchina con vulnerabilità già sfruttata (KEV)", "Maschine mit bereits ausgenutzter Schwachstelle (KEV)", "Machine with an already exploited vulnerability (KEV)", "Machine avec une vulnérabilité déjà exploitée (KEV)", "Máquina con una vulnerabilidad ya explotada (KEV)"],
    }
}

/// Why something was not checked (`cloud::model::CollectError` codes and `not_reported`).
fn cloud_reason(code: &str) -> &'static T {
    match code {
        "auth_failed" => &["credenziali rifiutate", "Zugangsdaten abgelehnt", "credentials refused", "identifiants refusés", "credenciales rechazadas"],
        "permission_denied" => &["permesso mancante", "Berechtigung fehlt", "permission missing", "autorisation manquante", "falta el permiso"],
        "network" => &["errore di rete", "Netzwerkfehler", "network error", "erreur réseau", "error de red"],
        "rate_limited" => &["troppe richieste", "zu viele Anfragen", "too many requests", "trop de requêtes", "demasiadas solicitudes"],
        "bad_answer" => &["risposta non valida", "ungültige Antwort", "invalid answer", "réponse invalide", "respuesta no válida"],
        "not_allowed_host" => &["host non consentito", "Host nicht erlaubt", "host not allowed", "hôte non autorisé", "host no permitido"],
        "not_reported" => &["valore non fornito dal provider", "Wert vom Anbieter nicht geliefert", "value not reported by the provider", "valeur non fournie par le fournisseur", "valor no proporcionado por el proveedor"],
        _ => &["non verificato", "nicht geprüft", "not checked", "non vérifié", "no comprobado"],
    }
}

/// The cloud section of every report: accounts, open findings by severity, the rules applied and
/// what could not be checked. It says "no problems found by these rules", never that a cloud is safe.
fn cloud_section(lang: usize, e: &Evidence) -> Section {
    let mut parts = vec![Part::Paragraph { spans: vec![Cell::text(detail(lang, e))] }];
    if e.state != State::NotVerified {
        let open: i64 = ["open_critical", "open_high", "open_medium", "open_low"].iter().filter_map(|k| e.facts.get(*k).and_then(Value::as_i64)).sum();
        let lead: &T = if open == 0 {
            &["Nessun problema trovato da queste regole:", "Keine Probleme durch diese Regeln gefunden:", "No problems found by these rules:", "Aucun problème trouvé par ces règles :", "Ningún problema encontrado por estas reglas:"]
        } else {
            &["Regole applicate:", "Angewandte Regeln:", "Rules applied:", "Règles appliquées :", "Reglas aplicadas:"]
        };
        parts.push(Part::Paragraph { spans: vec![Cell::bold(tr(lang, lead))] });
        parts.push(Part::List { items: crate::cloud::model::RULE_IDS.iter().map(|r| tr(lang, cloud_rule(r)).to_string()).collect() });
        let missing: Vec<String> = e.facts.get("not_checked_apis").and_then(Value::as_array).into_iter().flatten().map(|n| {
            let api = n["api"].as_str().unwrap_or_default();
            let what = api.strip_prefix("rule:").map_or_else(|| api.to_string(), |rule| tr(lang, cloud_rule(rule)).to_string());
            format!("{} — {what}: {}", n["provider"].as_str().unwrap_or_default(), tr(lang, cloud_reason(n["code"].as_str().unwrap_or_default())))
        }).collect();
        if !missing.is_empty() {
            parts.push(Part::Paragraph { spans: vec![Cell::bold(tr(lang, &["Non verificato (permesso mancante o valore non fornito):", "Nicht geprüft (Berechtigung fehlt oder Wert nicht geliefert):", "Not checked (missing permission or value not reported):", "Non vérifié (autorisation manquante ou valeur non fournie) :", "No comprobado (falta el permiso o valor no proporcionado):"])).colored(RED)] });
            parts.push(Part::List { items: missing });
        }
    }
    parts.push(Part::Paragraph { spans: vec![Cell::text(tr(lang, &[
        "Queste regole non dimostrano che gli account siano sicuri: Omnia legge soltanto le impostazioni e non modifica nulla nel cloud.",
        "Diese Regeln beweisen nicht, dass die Konten sicher sind: Omnia liest nur die Einstellungen und ändert nichts in der Cloud.",
        "These rules do not prove that the accounts are safe: Omnia only reads the settings and changes nothing in the cloud.",
        "Ces règles ne prouvent pas que les comptes sont sûrs : Omnia lit seulement les paramètres et ne modifie rien dans le cloud.",
        "Estas reglas no demuestran que las cuentas sean seguras: Omnia solo lee la configuración y no cambia nada en la nube.",
    ]))] });
    Section { title: tr(lang, &["Account cloud (Omnia Cloud)", "Cloud-Konten (Omnia Cloud)", "Cloud accounts (Omnia Cloud)", "Comptes cloud (Omnia Cloud)", "Cuentas en la nube (Omnia Cloud)"]).into(), parts }
}

fn state_cell(lang: usize, state: State) -> Cell {
    let kind = if state == State::Found { "success" } else { "danger" };
    Cell { size: Some(7.5), ..Cell::badge(tr(lang, state_label(state)), kind) }
}

/// What the ACN pack adds: the incident response plan text and the open vulnerabilities.
pub struct AcnExtras {
    pub plan_text: String,
    /// (asset, CVE, severity, KEV, fixed) KEV first.
    pub findings: Vec<(String, String, String, bool, String)>,
    /// Temporary protections of Omnia Shield (session 12), newest first.
    pub shield: Vec<ShieldRow>,
}

/// One temporary protection as the ACN pack lists it (`crate::shield::verify::evidence_rows`).
pub struct ShieldRow {
    pub device: String,
    pub cve: String,
    pub measure: String,
    /// `copied`, `applied`, `recorded_only`, `verified`, `removed` (`shield::protections`)
    pub state: String,
    /// Where the rules are: `copy`, `firewall`, `recorded_only`
    pub enforcement: String,
    pub verified_at: Option<f64>,
    pub created_at: Option<f64>,
    pub expires_at: Option<f64>,
    pub removed_at: Option<f64>,
}

/// Honest state words: "copied" is what an Admin said, "recorded only" does not block.
fn shield_state(lang: usize, state: &str) -> &'static str {
    tr(lang, match state {
        "applied" => &["applicata sul firewall di questo server", "in der Firewall dieses Servers angewendet", "applied in this server's firewall", "appliquée dans le pare-feu de ce serveur", "aplicada en el cortafuegos de este servidor"],
        "recorded_only" | "recorded" => &["solo registrata, il traffico non è bloccato", "nur aufgezeichnet, Verkehr nicht gesperrt", "recorded only, traffic not blocked", "seulement enregistrée, trafic non bloqué", "solo registrada, tráfico no bloqueado"],
        "copied" => &["regola copiata dall'Admin sul dispositivo (dichiarato)", "Regel vom Admin auf das Gerät kopiert (angegeben)", "rule copied to the device by the Admin (declared)", "règle copiée sur l'appareil par l'Admin (déclaré)", "regla copiada al dispositivo por el Admin (declarado)"],
        "removed" => &["rimossa", "entfernt", "removed", "retirée", "quitada"],
        _ => &["proposta, non applicata", "vorgeschlagen, nicht angewendet", "proposed, not applied", "proposée, non appliquée", "propuesta, no aplicada"],
    })
}

/// A verified protection is described by where its rules are (the verification date follows).
fn held_state(r: &ShieldRow) -> &str {
    match (r.state.as_str(), r.enforcement.as_str()) {
        ("verified", "firewall") => "applied",
        ("verified", "recorded_only") => "recorded_only",
        ("verified", _) => "copied",
        (state, _) => state,
    }
}

fn shield_section(lang: usize, rows: &[ShieldRow]) -> Section {
    let opt = |v: Option<f64>| v.map(Value::from).unwrap_or(Value::Null);
    let items: Vec<String> = rows.iter().map(|r| {
        let verified = match r.verified_at {
            Some(at) if r.state != "removed" => format!(" — {} {}", tr(lang, &["verificata il", "geprüft am", "verified on", "vérifiée le", "verificada el"]), date(lang, &Value::from(at))),
            _ => String::new(),
        };
        let end = if r.state == "removed" {
            format!("{} {}", tr(lang, &["rimossa il", "entfernt am", "removed on", "retirée le", "quitada el"]), date(lang, &opt(r.removed_at)))
        } else {
            format!("{} {}", tr(lang, &["scade il", "läuft ab am", "expires on", "expire le", "caduca el"]), date(lang, &opt(r.expires_at)))
        };
        let since = tr(lang, &["dal", "seit", "since", "depuis le", "desde el"]);
        format!("{} — {} — {} ({}){verified} — {since} {}, {end}", r.cve, r.device, r.measure, shield_state(lang, held_state(r)), date(lang, &opt(r.created_at)))
    }).collect();
    let parts = if items.is_empty() {
        vec![Part::Paragraph { spans: vec![Cell::text(tr(lang, &["Nessuna protezione temporanea registrata", "Keine vorübergehende Schutzmaßnahme aufgezeichnet", "No temporary protection recorded", "Aucune protection temporaire enregistrée", "Ninguna protección temporal registrada"]))] }]
    } else {
        vec![
            Part::Paragraph { spans: vec![Cell::text(tr(lang, &[
                "Misure temporanee in attesa dell'aggiornamento (virtual patching). Non sostituiscono la correzione della vulnerabilità.",
                "Vorübergehende Maßnahmen bis zum Update (Virtual Patching). Sie ersetzen nicht die Behebung der Schwachstelle.",
                "Temporary measures until the update is installed (virtual patching). They do not replace fixing the vulnerability.",
                "Mesures temporaires en attendant la mise à jour (virtual patching). Elles ne remplacent pas la correction de la vulnérabilité.",
                "Medidas temporales hasta instalar la actualización (virtual patching). No sustituyen la corrección de la vulnerabilidad.",
            ]))] },
            Part::List { items },
        ]
    };
    Section { title: tr(lang, &["Protezioni temporanee", "Vorübergehende Schutzmaßnahmen", "Temporary protections", "Protections temporaires", "Protecciones temporales"]).into(), parts }
}

fn columns(lang: usize) -> Vec<Column> {
    let t = |texts: &T| tr(lang, texts);
    vec![
        Column { title: t(&["Riferimento", "Referenz", "Reference", "Référence", "Referencia"]), width: 20.0, align: None },
        Column { title: t(&["Misura", "Maßnahme", "Measure", "Mesure", "Medida"]), width: 18.0, align: None },
        Column { title: t(&["Evidenza", "Nachweis", "Evidence", "Preuve", "Evidencia"]), width: 14.0, align: None },
        Column { title: t(&["Dettaglio", "Details", "Detail", "Détail", "Detalle"]), width: 34.0, align: None },
        Column { title: t(&["Stato", "Status", "State", "État", "Estado"]), width: 14.0, align: Some("center") },
    ]
}

/// The report of `framework` from the gathered evidence.
pub fn build(company: &str, lang: &str, framework: &Framework, evidence: &[Evidence], extras: Option<&AcnExtras>) -> Report {
    let l = lang_index(lang);
    let (generated, footer_time) = times();
    let mut rows = Vec::new();
    let (mut found, mut missing, mut unverified) = (0, 0, 0);
    for clause in framework.clauses {
        let state = clause_state(clause, evidence);
        match state {
            State::Found => found += 1,
            State::Missing => missing += 1,
            State::NotVerified => unverified += 1,
        }
        for (i, id) in clause.evidence.iter().enumerate() {
            let e = evidence.iter().find(|e| e.id == *id);
            let item_state = e.map_or(State::NotVerified, |e| e.state);
            let measure_cell = if i == 0 { Cell::bold(tr(l, measure(clause.measure))).colored(if state == State::Found { GREEN } else { RED }) } else { Cell::text("") };
            let reference = if i == 0 { Cell { size: Some(7.2), ..Cell::mono(clause.reference) } } else { Cell::text("") };
            let text = e.map(|e| detail(l, e)).unwrap_or_else(|| tr(l, &NOT_RUN).into());
            let detail_cell = if item_state == State::Found { Cell::text(text) } else { Cell::text(text).colored(RED) };
            rows.push(vec![reference, measure_cell, Cell::text(tr(l, evidence_name(id))), detail_cell, state_cell(l, item_state)]);
        }
    }
    let metric = |label: &T, n: usize, accent: &'static str| Metric { label: tr(l, label).into(), value: n.to_string(), accent: Some(accent), ..Default::default() };
    let mut sections = vec![Section {
        title: tr(l, &["Nota importante", "Wichtiger Hinweis", "Important notice", "Avis important", "Aviso importante"]).into(),
        parts: vec![Part::Paragraph { spans: vec![Cell::text(tr(l, &NOTICE))] }],
    }];
    // the cloud section, when the company has cloud accounts (or they could not be read)
    if let Some(e) = evidence.iter().find(|e| e.id == evidence::CLOUD).filter(|e| e.state == State::NotVerified || e.facts.get("accounts").and_then(Value::as_i64).unwrap_or(0) > 0) {
        sections.push(cloud_section(l, e));
    }
    if let Some(x) = extras {
        let plan = if x.plan_text.trim().is_empty() {
            vec![Part::Paragraph { spans: vec![Cell::bold(detail(l, evidence.iter().find(|e| e.id == evidence::INCIDENT_PLAN).unwrap_or(&Evidence { id: evidence::INCIDENT_PLAN, state: State::Missing, facts: Default::default() }))).colored(RED)] }]
        } else {
            x.plan_text.lines().filter(|line| !line.trim().is_empty()).map(|line| Part::Paragraph { spans: vec![Cell::text(line)] }).collect()
        };
        sections.push(Section { title: tr(l, evidence_name(evidence::INCIDENT_PLAN)).into(), parts: plan });
        let items: Vec<String> = x.findings.iter().map(|(asset, cve, severity, kev, fixed)| {
            let kev = if *kev { " — KEV" } else { "" };
            let fixed = if fixed.is_empty() { String::new() } else { format!(" — {} {fixed}", tr(l, &["corretta in", "behoben in", "fixed in", "corrigée en", "corregida en"])) };
            format!("{cve} ({severity}{kev}) — {asset}{fixed}")
        }).collect();
        let parts = if items.is_empty() {
            vec![Part::Paragraph { spans: vec![Cell::text(detail(l, evidence.iter().find(|e| e.id == evidence::VULNERABILITIES).unwrap_or(&Evidence { id: evidence::VULNERABILITIES, state: State::NotVerified, facts: Default::default() })))] }]
        } else {
            vec![Part::List { items }]
        };
        sections.push(Section { title: tr(l, evidence_name(evidence::VULNERABILITIES)).into(), parts });
        sections.push(shield_section(l, &x.shield));
    }
    let doc_title = tr(l, title(framework.id));
    Report {
        company: company.to_string(),
        subtitle: doc_title.into(),
        doc_title: doc_title.to_uppercase(),
        stamp: Some(tr(l, &["RAPPORTO DI EVIDENZE", "NACHWEISBERICHT", "EVIDENCE REPORT", "RAPPORT DE PREUVES", "INFORME DE EVIDENCIAS"]).into()),
        landscape: true,
        generated,
        footer_time,
        metrics: vec![
            metric(&["Misure con evidenza", "Maßnahmen mit Nachweis", "Measures with evidence", "Mesures avec preuve", "Medidas con evidencia"], found, GREEN),
            metric(&["Misure senza evidenza", "Maßnahmen ohne Nachweis", "Measures without evidence", "Mesures sans preuve", "Medidas sin evidencia"], missing, RED),
            metric(&["Non verificate", "Nicht geprüft", "Not verified", "Non vérifiées", "No verificadas"], unverified, RED),
        ],
        badges: vec![Cell::badge(tr(l, &["Non è una certificazione", "Keine Zertifizierung", "Not a certification", "Pas une certification", "No es una certificación"]), "warning")],
        sections,
        cards: vec![],
        section_title: Some(tr(l, &["Misure ed evidenze", "Maßnahmen und Nachweise", "Measures and evidence", "Mesures et preuves", "Medidas y evidencias"]).into()),
        plain_columns: true,
        columns: columns(l),
        rows,
        empty: Empty { text: String::new(), color: "#64748b" },
    }
}

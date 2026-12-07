// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The SOC audit report of `/api/ai/soc-audit` and the copilot, built only from what Omnia has
//! recorded: the inventory, the latest LAN scan, the threats, the quarantine and the open alarms.
//! A section without data says so; nothing (subnets, hosts, findings) is made up.
//! Italian, English and German like the copilot; any other language gets German, as the spoken text always did.

use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::py_compat::{py_str, truthy};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

const MAX_THREATS: i64 = 10;
const MAX_QUARANTINED: i64 = 10;
const MAX_LOG_CHARS: usize = 600;
const MIN_LOG_CHARS: usize = 50;

type Row = Map<String, Value>;

/// Everything the report quotes, read from the database.
pub struct SocData {
    assets: Vec<Row>,
    threats: Vec<Row>,
    quarantined: Vec<Row>,
    open_alarms: Vec<(String, i64)>,
    subnet_filter: Option<String>,
    last_scan: Option<Row>,
    unregistered: Vec<String>,
}

pub struct SocReport {
    pub answer: String,
    pub spoken: String,
    pub total_assets: usize,
    pub online_count: usize,
    pub offline_count: usize,
}

fn field<'a>(row: &'a Row, key: &str) -> &'a Value {
    row.get(key).unwrap_or(&Value::Null)
}

fn text(row: &Row, key: &str) -> String {
    let value = field(row, key);
    if truthy(value) { py_str(value) } else { "-".to_string() }
}

/// `presence::asset_state_is_online`; the old substring test also counted "Disconnesso" as online.
fn is_connected(row: &Row) -> bool {
    crate::presence::asset_state_is_online(field(row, "Stato_Connessione").as_str())
}

/// The /24 an IPv4 address belongs to ("192.0.2.0/24"), or None for anything else.
fn subnet_24(ip: &str) -> Option<String> {
    let [a, b, c, _] = ip.trim().parse::<Ipv4Addr>().ok()?.octets();
    Some(format!("{a}.{b}.{c}.0/24"))
}

/// The hosts of a scan's device list that are neither registered nor exempt (gateway, this host, exceptions).
fn unregistered_hosts(devices_json: &Value) -> Vec<String> {
    let devices: Vec<Value> = devices_json.as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
    let flag = |d: &Value, key: &str| d.get(key).and_then(Value::as_bool).unwrap_or(false);
    devices
        .iter()
        .filter(|d| !["is_registered", "is_exception", "is_system_protected", "is_default_gateway", "is_local_host", "is_host_server"].iter().any(|k| flag(d, k)))
        .filter_map(|d| d.get("ip").or_else(|| d.get("ip_address")).and_then(Value::as_str).map(str::to_string))
        .collect()
}

async fn rows(ctx: &AppContext, sql: &str) -> Vec<Row> {
    match sqlx::query(sql).fetch_all(&ctx.pool).await {
        Ok(found) => found.iter().map(row_to_object).collect(),
        Err(e) => {
            tracing::warn!("SOC report: query failed: {e}");
            Vec::new()
        }
    }
}

pub async fn collect(ctx: &AppContext) -> SocData {
    let assets = rows(ctx, "SELECT Nome, Tipo_Dispositivo, IP_Address, MAC_Address, Stato_Connessione, Conflitto_IP_Rilevato FROM Asset_Hardware ORDER BY ID").await;
    let threats = rows(ctx, &format!("SELECT threat_type, source_ip, source_mac, severity, details, status FROM Network_Threats ORDER BY id DESC LIMIT {MAX_THREATS}")).await;
    let quarantined = rows(ctx, &format!("SELECT ip_address, mac_address, hostname, reason, isolated_at FROM Quarantined_Devices ORDER BY isolated_at DESC LIMIT {MAX_QUARANTINED}")).await;
    let open_alarms = rows(ctx, "SELECT Tipo_Allarme, COUNT(*) AS n FROM Allarmi_Rete WHERE Risolto = 0 GROUP BY Tipo_Allarme ORDER BY n DESC")
        .await
        .iter()
        .map(|r| (text(r, "Tipo_Allarme"), field(r, "n").as_i64().unwrap_or(0)))
        .collect();
    let subnet_filter = rows(ctx, "SELECT value FROM system_settings WHERE key = 'scan_subnet_filter'")
        .await
        .first()
        .map(|r| py_str(field(r, "value")).trim().to_string())
        .filter(|s| !s.is_empty() && s != "None");
    let last_scan = rows(ctx, "SELECT timestamp, subnet, total_hosts, devices_json FROM lan_scan_history ORDER BY id DESC LIMIT 1").await.into_iter().next();
    let unregistered = last_scan.as_ref().map(|s| unregistered_hosts(field(s, "devices_json"))).unwrap_or_default();
    SocData { assets, threats, quarantined, open_alarms, subnet_filter, last_scan, unregistered }
}

/// The report's wording in one language. `{name}` placeholders are filled by `fill`.
struct Words {
    title: &'static str,
    target: &'static str,
    target_unknown: &'static str,
    method: &'static str,
    h_topology: &'static str,
    assets: &'static str,
    no_assets: &'static str,
    last_scan: &'static str,
    no_scan: &'static str,
    one_subnet: &'static str,
    many_subnets: &'static str,
    no_ip: &'static str,
    h_threats: &'static str,
    active_threats: &'static str,
    no_threats: &'static str,
    threat_line: &'static str,
    quarantined: &'static str,
    no_quarantined: &'static str,
    offline: &'static str,
    open_alarms: &'static str,
    no_alarms: &'static str,
    traffic: &'static str,
    log_evidence: &'static str,
    h_config: &'static str,
    ip_conflicts: &'static str,
    unregistered: &'static str,
    no_config: &'static str,
    h_gaps: &'static str,
    gaps: &'static str,
    h_actions: &'static str,
    act_threats: &'static str,
    act_unregistered: &'static str,
    act_conflicts: &'static str,
    act_offline: &'static str,
    act_alarms: &'static str,
    act_segment: &'static str,
    no_actions: &'static str,
    spoken: &'static str,
}

const IT: Words = Words {
    title: "# 🛡️ AUDIT SOC & THREAT HUNTING",
    target: "**Rete analizzata:** {subnets}",
    target_unknown: "**Rete analizzata:** non nota (nessun filtro subnet impostato e nessuna scansione LAN registrata)",
    method: "**Fonti:** inventario Omnia, ultima scansione LAN, minacce rilevate, quarantena e allarmi aperti. Il report riporta solo dati registrati.",
    h_topology: "## 1. TOPOLOGIA",
    assets: "- **Apparati censiti:** {total} ({online} online, {offline} offline):",
    no_assets: "- **Apparati censiti:** nessuno nell'inventario.",
    last_scan: "- **Ultima scansione LAN:** {time} sulla subnet `{subnet}`, {hosts} host rilevati.",
    no_scan: "- **Ultima scansione LAN:** nessuna scansione registrata.",
    one_subnet: "- **Segmentazione:** tutti i {count} apparati con IP sono nella stessa subnet `{subnet}`; dall'inventario non risulta alcuna separazione tra reparti o tipi di dispositivo.",
    many_subnets: "- **Segmentazione:** gli apparati con IP sono distribuiti su {count} subnet: {list}.",
    no_ip: "- **Segmentazione:** nessun apparato in inventario ha un indirizzo IPv4.",
    h_threats: "## 2. MINACCE E ATTACCHI",
    active_threats: "- **Minacce attive:** {count}. Ultime minacce registrate:",
    no_threats: "- **Minacce:** nessuna minaccia registrata.",
    threat_line: "  • **[{severity}]** {kind} da IP `{ip}` (MAC `{mac}`): {details} (stato: {status})",
    quarantined: "- **Dispositivi in quarantena:** {count}:",
    no_quarantined: "- **Dispositivi in quarantena:** nessuno.",
    offline: "- **Apparati non raggiungibili:** {count}, da verificare (guasto, spegnimento o disservizio di rete).",
    open_alarms: "- **Allarmi di rete aperti:** {list}.",
    no_alarms: "- **Allarmi di rete aperti:** nessuno.",
    traffic: "- **Malware, botnet e comunicazioni C2:** non valutabili; Omnia non registra i flussi di traffico dei dispositivi.",
    log_evidence: "**Log/dati forniti per l'analisi:**",
    h_config: "## 3. ANOMALIE DI CONFIGURAZIONE",
    ip_conflicts: "- **Conflitti IP rilevati:** {list}.",
    unregistered: "- **Host non registrati nell'ultima scansione:** {count}: {list}.",
    no_config: "- Nessuna anomalia di configurazione nei dati disponibili (conflitti IP, host non registrati).",
    h_gaps: "## 4. MANCANZE STRUTTURALI",
    gaps: "- Non valutabili dai dati Omnia: la configurazione di switch, firewall ed endpoint (VLAN, 802.1X, EDR, IDS) non viene letta.",
    h_actions: "## 5. AZIONI CONSIGLIATE",
    act_threats: "- 🚨 Verificare e contenere le {count} minacce attive (Centro Sicurezza).",
    act_unregistered: "- 🔧 Identificare gli host non registrati ({count}): censirli o bloccarli.",
    act_conflicts: "- 🔧 Risolvere i conflitti IP degli apparati indicati.",
    act_offline: "- 🔧 Controllare gli apparati offline ({count}).",
    act_alarms: "- 🔧 Esaminare e chiudere gli allarmi di rete aperti ({count}).",
    act_segment: "- 🛡️ Valutare la separazione in VLAN di uffici, produzione e dispositivi mobili: oggi condividono una sola subnet.",
    no_actions: "- Nessuna azione urgente dai dati attuali.",
    spoken: "Audit SOC completato: {total} apparati, {offline} offline, {threats} minacce attive. Il report completo è a schermo.",
};

const EN: Words = Words {
    title: "# 🛡️ SOC AUDIT & THREAT HUNTING",
    target: "**Network analysed:** {subnets}",
    target_unknown: "**Network analysed:** unknown (no subnet filter set and no LAN scan recorded)",
    method: "**Sources:** Omnia inventory, latest LAN scan, detected threats, quarantine and open alarms. The report only states recorded data.",
    h_topology: "## 1. TOPOLOGY",
    assets: "- **Registered devices:** {total} ({online} online, {offline} offline):",
    no_assets: "- **Registered devices:** none in the inventory.",
    last_scan: "- **Latest LAN scan:** {time} on subnet `{subnet}`, {hosts} hosts found.",
    no_scan: "- **Latest LAN scan:** no scan recorded.",
    one_subnet: "- **Segmentation:** all {count} devices with an IP are in the same subnet `{subnet}`; the inventory shows no separation between departments or device types.",
    many_subnets: "- **Segmentation:** the devices with an IP are spread over {count} subnets: {list}.",
    no_ip: "- **Segmentation:** no device in the inventory has an IPv4 address.",
    h_threats: "## 2. THREATS AND ATTACKS",
    active_threats: "- **Active threats:** {count}. Latest recorded threats:",
    no_threats: "- **Threats:** none recorded.",
    threat_line: "  • **[{severity}]** {kind} from IP `{ip}` (MAC `{mac}`): {details} (status: {status})",
    quarantined: "- **Quarantined devices:** {count}:",
    no_quarantined: "- **Quarantined devices:** none.",
    offline: "- **Unreachable devices:** {count}, to be checked (fault, power-off or network outage).",
    open_alarms: "- **Open network alarms:** {list}.",
    no_alarms: "- **Open network alarms:** none.",
    traffic: "- **Malware, botnets and C2 traffic:** not assessable; Omnia does not record the devices' traffic flows.",
    log_evidence: "**Logs/data provided for the analysis:**",
    h_config: "## 3. CONFIGURATION ANOMALIES",
    ip_conflicts: "- **IP conflicts detected:** {list}.",
    unregistered: "- **Unregistered hosts in the latest scan:** {count}: {list}.",
    no_config: "- No configuration anomaly in the available data (IP conflicts, unregistered hosts).",
    h_gaps: "## 4. STRUCTURAL GAPS",
    gaps: "- Not assessable from Omnia data: the configuration of switches, firewalls and endpoints (VLAN, 802.1X, EDR, IDS) is not read.",
    h_actions: "## 5. RECOMMENDED ACTIONS",
    act_threats: "- 🚨 Check and contain the {count} active threats (Security Center).",
    act_unregistered: "- 🔧 Identify the {count} unregistered hosts: register or block them.",
    act_conflicts: "- 🔧 Resolve the IP conflicts of the devices listed.",
    act_offline: "- 🔧 Check the {count} offline devices.",
    act_alarms: "- 🔧 Review and close the {count} open network alarms.",
    act_segment: "- 🛡️ Consider separate VLANs for offices, production and mobile devices: today they share one subnet.",
    no_actions: "- No urgent action from the current data.",
    spoken: "SOC audit completed: {total} devices, {offline} offline, {threats} active threats. The full report is on screen.",
};

const DE: Words = Words {
    title: "# 🛡️ SOC-AUDIT & THREAT HUNTING",
    target: "**Analysiertes Netz:** {subnets}",
    target_unknown: "**Analysiertes Netz:** unbekannt (kein Subnetzfilter gesetzt und kein LAN-Scan gespeichert)",
    method: "**Quellen:** Omnia-Inventar, letzter LAN-Scan, erkannte Bedrohungen, Quarantäne und offene Alarme. Der Bericht nennt nur gespeicherte Daten.",
    h_topology: "## 1. TOPOLOGIE",
    assets: "- **Erfasste Geräte:** {total} ({online} online, {offline} offline):",
    no_assets: "- **Erfasste Geräte:** keine im Inventar.",
    last_scan: "- **Letzter LAN-Scan:** {time} im Subnetz `{subnet}`, {hosts} Hosts gefunden.",
    no_scan: "- **Letzter LAN-Scan:** kein Scan gespeichert.",
    one_subnet: "- **Segmentierung:** alle {count} Geräte mit IP liegen im selben Subnetz `{subnet}`; das Inventar zeigt keine Trennung zwischen Abteilungen oder Gerätetypen.",
    many_subnets: "- **Segmentierung:** die Geräte mit IP verteilen sich auf {count} Subnetze: {list}.",
    no_ip: "- **Segmentierung:** kein Gerät im Inventar hat eine IPv4-Adresse.",
    h_threats: "## 2. BEDROHUNGEN UND ANGRIFFE",
    active_threats: "- **Aktive Bedrohungen:** {count}. Zuletzt gespeicherte Bedrohungen:",
    no_threats: "- **Bedrohungen:** keine gespeichert.",
    threat_line: "  • **[{severity}]** {kind} von IP `{ip}` (MAC `{mac}`): {details} (Status: {status})",
    quarantined: "- **Geräte in Quarantäne:** {count}:",
    no_quarantined: "- **Geräte in Quarantäne:** keine.",
    offline: "- **Nicht erreichbare Geräte:** {count}, zu prüfen (Defekt, ausgeschaltet oder Netzwerkausfall).",
    open_alarms: "- **Offene Netzwerkalarme:** {list}.",
    no_alarms: "- **Offene Netzwerkalarme:** keine.",
    traffic: "- **Malware, Botnetze und C2-Verkehr:** nicht bewertbar; Omnia zeichnet die Verkehrsflüsse der Geräte nicht auf.",
    log_evidence: "**Für die Analyse übergebene Logs/Daten:**",
    h_config: "## 3. KONFIGURATIONSFEHLER",
    ip_conflicts: "- **Erkannte IP-Konflikte:** {list}.",
    unregistered: "- **Nicht registrierte Hosts im letzten Scan:** {count}: {list}.",
    no_config: "- Keine Konfigurationsauffälligkeit in den vorhandenen Daten (IP-Konflikte, nicht registrierte Hosts).",
    h_gaps: "## 4. STRUKTURELLE LÜCKEN",
    gaps: "- Aus den Omnia-Daten nicht bewertbar: die Konfiguration von Switches, Firewalls und Endgeräten (VLAN, 802.1X, EDR, IDS) wird nicht gelesen.",
    h_actions: "## 5. EMPFOHLENE MASSNAHMEN",
    act_threats: "- 🚨 Die {count} aktiven Bedrohungen prüfen und eindämmen (Sicherheitszentrale).",
    act_unregistered: "- 🔧 Die {count} nicht registrierten Hosts identifizieren: erfassen oder sperren.",
    act_conflicts: "- 🔧 Die IP-Konflikte der genannten Geräte beheben.",
    act_offline: "- 🔧 Die {count} Offline-Geräte prüfen.",
    act_alarms: "- 🔧 Die {count} offenen Netzwerkalarme prüfen und schließen.",
    act_segment: "- 🛡️ Getrennte VLANs für Büro, Produktion und mobile Geräte erwägen: heute teilen sie sich ein Subnetz.",
    no_actions: "- Nach den aktuellen Daten keine dringende Maßnahme.",
    spoken: "SOC-Audit abgeschlossen: {total} Geräte, {offline} offline, {threats} aktive Bedrohungen. Der vollständige Bericht ist auf dem Bildschirm.",
};

fn words(lang: &str) -> &'static Words {
    match lang {
        "it" => &IT,
        "en" => &EN,
        _ => &DE,
    }
}

fn fill(template: &str, values: &[(&str, String)]) -> String {
    values.iter().fold(template.to_string(), |acc, (key, value)| acc.replace(&format!("{{{key}}}"), value))
}

/// Section 1; returns the /24 subnets of the inventory with their device counts.
fn topology(d: &SocData, w: &Words, online: usize, out: &mut Vec<String>) -> BTreeMap<String, usize> {
    out.push(w.h_topology.to_string());
    if d.assets.is_empty() {
        out.push(w.no_assets.to_string());
    } else {
        let offline = d.assets.len() - online;
        out.push(fill(w.assets, &[("total", d.assets.len().to_string()), ("online", online.to_string()), ("offline", offline.to_string())]));
        for a in &d.assets {
            let state = if is_connected(a) { "🟢 Online" } else { "🔴 Offline" };
            out.push(format!("  • **{}** (`{}`): *{}* [{}] - {state}", text(a, "IP_Address"), text(a, "MAC_Address"), text(a, "Nome"), text(a, "Tipo_Dispositivo")));
        }
    }
    out.push(match &d.last_scan {
        Some(s) => fill(w.last_scan, &[("time", text(s, "timestamp")), ("subnet", text(s, "subnet")), ("hosts", text(s, "total_hosts"))]),
        None => w.no_scan.to_string(),
    });
    let mut subnets = BTreeMap::new();
    for subnet in d.assets.iter().filter_map(|a| subnet_24(&py_str(field(a, "IP_Address")))) {
        *subnets.entry(subnet).or_insert(0) += 1;
    }
    let with_ip: usize = subnets.values().sum();
    out.push(match subnets.len() {
        0 => w.no_ip.to_string(),
        1 => fill(w.one_subnet, &[("count", with_ip.to_string()), ("subnet", subnets.keys().next().cloned().unwrap_or_default())]),
        n => fill(w.many_subnets, &[("count", n.to_string()), ("list", subnets.iter().map(|(s, c)| format!("`{s}` ({c})")).collect::<Vec<_>>().join(", "))]),
    });
    subnets
}

/// Section 2.
fn threats(d: &SocData, w: &Words, offline: usize, active: usize, input: Option<&str>, out: &mut Vec<String>) {
    out.push(w.h_threats.to_string());
    if d.threats.is_empty() {
        out.push(w.no_threats.to_string());
    } else {
        out.push(fill(w.active_threats, &[("count", active.to_string())]));
        for t in &d.threats {
            out.push(fill(w.threat_line, &[
                ("severity", text(t, "severity")), ("kind", text(t, "threat_type")), ("ip", text(t, "source_ip")),
                ("mac", text(t, "source_mac")), ("details", text(t, "details")), ("status", text(t, "status")),
            ]));
        }
    }
    if d.quarantined.is_empty() {
        out.push(w.no_quarantined.to_string());
    } else {
        out.push(fill(w.quarantined, &[("count", d.quarantined.len().to_string())]));
        for q in &d.quarantined {
            out.push(format!("  • `{}` (`{}`) {}: {} ({})", text(q, "ip_address"), text(q, "mac_address"), text(q, "hostname"), text(q, "reason"), text(q, "isolated_at")));
        }
    }
    if offline > 0 {
        out.push(fill(w.offline, &[("count", offline.to_string())]));
    }
    out.push(if d.open_alarms.is_empty() {
        w.no_alarms.to_string()
    } else {
        fill(w.open_alarms, &[("list", d.open_alarms.iter().map(|(kind, n)| format!("{kind} ({n})")).collect::<Vec<_>>().join(", "))])
    });
    out.push(w.traffic.to_string());
    if let Some(log) = input.filter(|t| t.chars().count() > MIN_LOG_CHARS) {
        out.push(format!("\n{}\n```text\n{}...\n```", w.log_evidence, log.chars().take(MAX_LOG_CHARS).collect::<String>()));
    }
}

fn conflicts(d: &SocData) -> Vec<String> {
    d.assets.iter().filter(|a| truthy(field(a, "Conflitto_IP_Rilevato"))).map(|a| format!("`{}` ({})", text(a, "IP_Address"), text(a, "Nome"))).collect()
}

/// Section 5: one action per finding, the VLAN advice only when every device shares one subnet.
fn actions(d: &SocData, w: &Words, counts: (usize, usize, usize, i64), single_subnet: bool) -> Vec<String> {
    let (active, conflict_count, offline, alarm_count) = counts;
    let mut out = Vec::new();
    if active > 0 {
        out.push(fill(w.act_threats, &[("count", active.to_string())]));
    }
    if !d.unregistered.is_empty() {
        out.push(fill(w.act_unregistered, &[("count", d.unregistered.len().to_string())]));
    }
    if conflict_count > 0 {
        out.push(w.act_conflicts.to_string());
    }
    if offline > 0 {
        out.push(fill(w.act_offline, &[("count", offline.to_string())]));
    }
    if alarm_count > 0 {
        out.push(fill(w.act_alarms, &[("count", alarm_count.to_string())]));
    }
    if single_subnet {
        out.push(w.act_segment.to_string());
    }
    if out.is_empty() {
        out.push(w.no_actions.to_string());
    }
    out
}

/// The five sections, the spoken summary and the counts the route returns.
pub fn render(d: &SocData, lang: &str, input: Option<&str>) -> SocReport {
    let w = words(lang);
    let online = d.assets.iter().filter(|a| is_connected(a)).count();
    let offline = d.assets.len() - online;
    let active = d.threats.iter().filter(|t| py_str(field(t, "status")) == "active").count();
    let alarm_count: i64 = d.open_alarms.iter().map(|(_, n)| n).sum();

    let mut body = Vec::new();
    let subnets = topology(d, w, online, &mut body);
    let target = d
        .subnet_filter
        .clone()
        .or_else(|| d.last_scan.as_ref().map(|s| py_str(field(s, "subnet"))).filter(|s| !s.is_empty() && s != "None"))
        .or_else(|| (!subnets.is_empty()).then(|| subnets.keys().cloned().collect::<Vec<_>>().join(", ")));
    let mut out = vec![
        w.title.to_string(),
        match target {
            Some(subnets) => fill(w.target, &[("subnets", format!("`{subnets}`"))]),
            None => w.target_unknown.to_string(),
        },
        w.method.to_string(),
        "\n---\n".to_string(),
    ];
    out.extend(body);
    out.push(String::new());
    threats(d, w, offline, active, input, &mut out);
    out.push(String::new());

    out.push(w.h_config.to_string());
    let conflicts = conflicts(d);
    if !conflicts.is_empty() {
        out.push(fill(w.ip_conflicts, &[("list", conflicts.join(", "))]));
    }
    if !d.unregistered.is_empty() {
        let list = d.unregistered.iter().map(|ip| format!("`{ip}`")).collect::<Vec<_>>().join(", ");
        out.push(fill(w.unregistered, &[("count", d.unregistered.len().to_string()), ("list", list)]));
    }
    if conflicts.is_empty() && d.unregistered.is_empty() {
        out.push(w.no_config.to_string());
    }
    out.extend([String::new(), w.h_gaps.to_string(), w.gaps.to_string(), String::new(), w.h_actions.to_string()]);
    let single_subnet = subnets.len() == 1 && subnets.values().sum::<usize>() > 1;
    out.extend(actions(d, w, (active, conflicts.len(), offline, alarm_count), single_subnet));

    let spoken = fill(w.spoken, &[("total", d.assets.len().to_string()), ("offline", offline.to_string()), ("threats", active.to_string())]);
    SocReport { answer: out.join("\n") + "\n", spoken, total_assets: d.assets.len(), online_count: online, offline_count: offline }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(value: Value) -> Row {
        value.as_object().cloned().unwrap()
    }

    fn data() -> SocData {
        SocData {
            assets: vec![
                row(json!({"Nome": "PC 1", "Tipo_Dispositivo": "PC", "IP_Address": "192.0.2.10", "MAC_Address": "AA:00:00:00:00:01", "Stato_Connessione": "Connesso", "Conflitto_IP_Rilevato": 0})),
                row(json!({"Nome": "Zebra", "Tipo_Dispositivo": "Stampante", "IP_Address": "192.0.2.11", "MAC_Address": "AA:00:00:00:00:02", "Stato_Connessione": "Offline", "Conflitto_IP_Rilevato": 1})),
            ],
            threats: vec![row(json!({"threat_type": "ARP_SPOOFING", "source_ip": "192.0.2.99", "source_mac": "AA:00:00:00:00:99", "severity": "HIGH", "details": "flood", "status": "active"}))],
            quarantined: vec![],
            open_alarms: vec![("Connection Loss".to_string(), 3)],
            subnet_filter: None,
            last_scan: Some(row(json!({"timestamp": "2026-10-31 16:47:04", "subnet": "192.0.2.0/24", "total_hosts": 3,
                "devices_json": "[{\"ip\": \"192.0.2.10\", \"is_registered\": true}, {\"ip\": \"192.0.2.1\", \"is_default_gateway\": true}, {\"ip\": \"192.0.2.50\", \"is_registered\": false}]"}))),
            unregistered: vec![],
        }
    }

    #[test]
    fn disconnected_devices_are_not_counted_online() {
        let state = |s: Value| is_connected(&row(json!({ "Stato_Connessione": s })));
        assert!(state(json!("Connesso")) && state(json!("Online")) && state(json!("online")));
        assert!(!state(json!("Disconnesso")) && !state(json!("wartung")) && !state(json!("Offline")) && !state(Value::Null));
    }

    #[test]
    fn unregistered_hosts_skip_registered_and_exempt_devices() {
        let scan = data().last_scan.unwrap();
        assert_eq!(unregistered_hosts(field(&scan, "devices_json")), vec!["192.0.2.50"]);
        assert!(unregistered_hosts(&Value::Null).is_empty());
    }

    #[test]
    fn report_quotes_only_recorded_data() {
        let mut d = data();
        d.unregistered = vec!["192.0.2.50".to_string()];
        let r = render(&d, "it", None);
        assert_eq!((r.total_assets, r.online_count, r.offline_count), (2, 1, 1));
        assert!(r.answer.contains("**Rete analizzata:** `192.0.2.0/24`"));
        assert!(r.answer.contains("tutti i 2 apparati con IP sono nella stessa subnet `192.0.2.0/24`"));
        assert!(r.answer.contains("  • **[HIGH]** ARP_SPOOFING da IP `192.0.2.99`"));
        assert!(r.answer.contains("**Conflitti IP rilevati:** `192.0.2.11` (Zebra)"));
        assert!(r.answer.contains("**Host non registrati nell'ultima scansione:** 1: `192.0.2.50`"));
        assert!(r.answer.contains("Connection Loss (3)"));
        assert!(!r.answer.contains("192.168."));
        assert_eq!(r.spoken, "Audit SOC completato: 2 apparati, 1 offline, 1 minacce attive. Il report completo è a schermo.");
    }

    #[test]
    fn empty_database_says_so() {
        let d = SocData { assets: vec![], threats: vec![], quarantined: vec![], open_alarms: vec![], subnet_filter: None, last_scan: None, unregistered: vec![] };
        let r = render(&d, "en", None);
        assert_eq!((r.total_assets, r.online_count, r.offline_count), (0, 0, 0));
        for line in [EN.target_unknown, EN.no_assets, EN.no_scan, EN.no_ip, EN.no_threats, EN.no_quarantined, EN.no_alarms, EN.no_config, EN.no_actions] {
            assert!(r.answer.contains(line), "{line}");
        }
    }

    #[test]
    fn subnet_filter_wins_and_other_languages_get_german() {
        let mut d = data();
        d.subnet_filter = Some("10.1.0.0/16".to_string());
        let r = render(&d, "fr", Some(&"x".repeat(60)));
        assert!(r.answer.contains("**Analysiertes Netz:** `10.1.0.0/16`"));
        assert!(r.answer.contains(DE.log_evidence));
        assert!(r.spoken.starts_with("SOC-Audit abgeschlossen: 2 Geräte"));
    }
}

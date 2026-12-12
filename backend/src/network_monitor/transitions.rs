// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What happens when a device comes back or drops: the compare-and-set state writes, the
//! disconnection history, the cause, the log file line and the real-time events.

use super::asset::{format_duration, opt_json, parse_iso, py_text, Asset};
use super::cycle::{CycleClock, CycleResults};
use crate::context::AppContext;
use crate::correlation::{self, FlapHistory};
use crate::presence;
use crate::py_compat::isoformat;
use serde_json::json;
use tokio::io::AsyncWriteExt;

const LOG_FILE: &str = crate::fleet_log_routes::LOG_FILE;

/// Appends one line to the disconnection log. A log grown to `MAX_LOG_BYTES` is moved to
/// `<name>.1` first (the one before is dropped), and the new log starts with its header.
async fn append_log_line(line: String, lang: &str) {
    let dir = crate::fleet_log_routes::log_dir();
    let written = async {
        tokio::fs::create_dir_all(&dir).await?;
        let path = dir.join(LOG_FILE);
        let size = tokio::fs::metadata(&path).await.map(|m| m.len()).ok();
        let rotated = size.is_some_and(|len| len >= crate::fleet_log_routes::MAX_LOG_BYTES);
        if rotated {
            tokio::fs::rename(&path, crate::fleet_log_routes::rotated_path(&dir)).await?;
        }
        let mut file = tokio::fs::OpenOptions::new().create(true).append(true).open(&path).await?;
        if rotated {
            let created = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            file.write_all(crate::fleet_log_routes::header(lang, &created).as_bytes()).await?;
        }
        file.write_all(line.as_bytes()).await?;
        file.flush().await
    };
    if let Err(e) = written.await {
        tracing::error!("Error writing to disconnection log file: {e}");
    }
}

/// Words of a log line in one interface language; `IP=` and `MAC=` stay as they are in every
/// language. German is the wording Python wrote (the parity tests replay it).
struct LogWords {
    dropped: &'static str,
    back: &'static str,
    device: &'static str,
    area: &'static str,
    cause: &'static str,
    online_before: &'static str,
    total: &'static str,
    times: &'static str,
    restored: &'static str,
    unstable: &'static str,
    changes_in_5_min: &'static str,
    offline_for: &'static str,
}

fn log_words(lang: &str) -> LogWords {
    match lang {
        "de" => LogWords {
            dropped: "VERBINDUNGSABBRUCH GERÄT", back: "WIEDERVERBINDUNG GERÄT", device: "Gerät", area: "Bereich/AP",
            cause: "Diagnose", online_before: "Online-Dauer vor Fehler", total: "Gesamte Verbindungsabbrüche", times: "Mal",
            restored: "Verbindung wiederhergestellt (Online)", unstable: "Instabile Verbindung", changes_in_5_min: "Wechsel in 5 Min", offline_for: "Offline-Dauer",
        },
        "en" => LogWords {
            dropped: "DEVICE DISCONNECTED", back: "DEVICE RECONNECTED", device: "Device", area: "Area/AP",
            cause: "Diagnosis", online_before: "Online time before the failure", total: "Total disconnections", times: "times",
            restored: "Connection restored (online)", unstable: "Unstable connection", changes_in_5_min: "changes in 5 min", offline_for: "Offline for",
        },
        "fr" => LogWords {
            dropped: "APPAREIL DÉCONNECTÉ", back: "APPAREIL RECONNECTÉ", device: "Appareil", area: "Zone/AP",
            cause: "Diagnostic", online_before: "Durée en ligne avant la panne", total: "Déconnexions au total", times: "fois",
            restored: "Connexion rétablie (en ligne)", unstable: "Connexion instable", changes_in_5_min: "changements en 5 min", offline_for: "Hors ligne pendant",
        },
        "es" => LogWords {
            dropped: "DISPOSITIVO DESCONECTADO", back: "DISPOSITIVO RECONECTADO", device: "Dispositivo", area: "Área/AP",
            cause: "Diagnóstico", online_before: "Tiempo en línea antes del fallo", total: "Desconexiones totales", times: "veces",
            restored: "Conexión restablecida (en línea)", unstable: "Conexión inestable", changes_in_5_min: "cambios en 5 min", offline_for: "Sin conexión durante",
        },
        _ => LogWords {
            dropped: "DISPOSITIVO DISCONNESSO", back: "DISPOSITIVO RICONNESSO", device: "Dispositivo", area: "Area/AP",
            cause: "Diagnosi", online_before: "Tempo online prima dell'errore", total: "Disconnessioni totali", times: "volte",
            restored: "Connessione ripristinata (online)", unstable: "Connessione instabile", changes_in_5_min: "cambi in 5 min", offline_for: "Offline per",
        },
    }
}

/// What a disconnection-log line says about one device.
struct LogDevice<'a> {
    when: &'a str,
    name: &'a str,
    ip: &'a str,
    mac: &'a str,
    access_point: &'a str,
}

/// `online`: how long the device had been online before it dropped, `None` when Omnia never saw
/// it answer since its last drop or since it was added (written "—", never an invented time).
fn drop_line(lang: &str, d: &LogDevice, cause: &str, online: Option<(&str, i64)>, total: impl std::fmt::Display) -> String {
    let w = log_words(lang);
    let online = online.map_or_else(|| "—".to_string(), |(duration, seconds)| format!("{duration} ({seconds}s)"));
    format!(
        "[{}] {}: {}='{}' | IP={} | MAC={} | {}='{}' | {}: {cause} | {}: {online} | {}: {total} {}\n",
        d.when, w.dropped, w.device, d.name, d.ip, d.mac, w.area, d.access_point, w.cause, w.online_before, w.total, w.times
    )
}

/// `offline`: how long the device was down (its open drop row), when there is one.
fn reconnect_line(lang: &str, d: &LogDevice, flapping_changes: Option<impl std::fmt::Display>, offline: Option<(&str, i64)>) -> String {
    let w = log_words(lang);
    let note = flapping_changes.map(|n| format!(" [{}: {n} {}]", w.unstable, w.changes_in_5_min)).unwrap_or_default();
    let down = offline.map(|(duration, seconds)| format!(" | {}: {duration} ({seconds}s)", w.offline_for)).unwrap_or_default();
    format!(
        "[{}] {}: {}='{}' | IP={} | MAC={} | {}='{}' | {}{note}{down}.\n",
        d.when, w.back, w.device, d.name, d.ip, d.mac, w.area, d.access_point, w.restored
    )
}

/// The language of the log lines: the installation's digest language (no caller in a background job).
async fn log_language(ctx: &AppContext) -> String {
    crate::digests::language(ctx).await
}
/// What one cycle learned about one asset.
pub(super) struct Probe {
    pub(super) rtt: f64,
    pub(super) service: String,
    pub(super) service_detail: String,
    pub(super) ip_conflict: i64,
    pub(super) arp_mac: Option<String>,
    pub(super) corridor: String,
    pub(super) access_point: String,
    pub(super) mobile: bool,
    pub(super) previous: String,
}

pub(super) async fn reconnected(ctx: &AppContext, flaps: &mut FlapHistory, asset: &Asset, p: &Probe, clock: &CycleClock) -> Result<(), sqlx::Error> {
    if p.previous != "Disconnesso" {
        sqlx::query(
            "UPDATE Asset_Hardware SET Stato_Connessione = 'Connesso', Fallimenti_Ping = 0, Ultimo_Ping = ?, \
             Connesso_Da = COALESCE(Connesso_Da, ?), Latenza_ms = ?, Porta_Servizio_Stato = ?, Dettaglio_Servizio = ?, \
             Conflitto_IP_Rilevato = ? WHERE MAC_Address = ?",
        )
        .bind(&clock.iso)
        .bind(&clock.iso)
        .bind(p.rtt)
        .bind(&p.service)
        .bind(&p.service_detail)
        .bind(p.ip_conflict)
        .bind(&asset.mac)
        .execute(&ctx.pool)
        .await?;
        return Ok(());
    }
    // compare-and-set: only the writer that sees the device come back logs it
    let changed = sqlx::query(
        "UPDATE Asset_Hardware SET Stato_Connessione = 'Connesso', Fallimenti_Ping = 0, Ultimo_Ping = ?, Connesso_Da = ?, \
         Latenza_ms = ?, Porta_Servizio_Stato = ?, Dettaglio_Servizio = ?, Conflitto_IP_Rilevato = ? \
         WHERE MAC_Address = ? AND Stato_Connessione = 'Disconnesso'",
    )
    .bind(&clock.iso)
    .bind(&clock.iso)
    .bind(p.rtt)
    .bind(&p.service)
    .bind(&p.service_detail)
    .bind(p.ip_conflict)
    .bind(&asset.mac)
    .execute(&ctx.pool)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    let offline_secs = close_open_drop(ctx, &asset.mac, clock).await?;
    let recent = if p.mobile { 0 } else { flaps.record(&asset.mac, clock.epoch) };
    let flapping = !p.mobile && correlation::is_flapping(recent);
    let (name, ip) = (py_text(&asset.name), py_text(&asset.ip));
    let device = LogDevice { when: &clock.log, name: &name, ip: &ip, mac: &asset.mac, access_point: &p.access_point };
    let lang = log_language(ctx).await;
    let offline = offline_secs.map(|secs| (format_duration(secs), secs));
    append_log_line(reconnect_line(&lang, &device, flapping.then_some(recent), offline.as_ref().map(|(d, s)| (d.as_str(), *s))), &lang).await;
    ctx.hub.publish(
        &json!({ "event": "device_reconnected", "data": {
            "nome": opt_json(&asset.name), "mac": asset.mac, "ip": opt_json(&asset.ip), "status": "Connesso", "stato": "Connesso",
            "tipo_dispositivo": opt_json(&asset.kind), "is_mobile": p.mobile, "latenza_ms": p.rtt, "rtt": p.rtt,
            "servizio": p.service, "is_flapping": flapping, "timestamp": clock.iso,
        }})
        .to_string(),
    );
    ctx.hub.publish(
        &json!({ "event": "asset_status_change", "data": {
            "mac": asset.mac, "ip": opt_json(&asset.ip), "nome": opt_json(&asset.name), "status": "Connesso", "stato": "Connesso",
            "tipo_dispositivo": opt_json(&asset.kind), "is_mobile": p.mobile, "latenza_ms": p.rtt, "rtt": p.rtt, "timestamp": clock.iso,
        }})
        .to_string(),
    );
    Ok(())
}

/// Closes the device's open drop (its newest history row, when it has no reconnection yet): the
/// moment it answered again and how long it was offline, at least one second. Older open rows
/// (written before reconnections were recorded) are left as they are: their end is not known.
/// Returns the offline seconds, `None` when there is no open row or its drop time is unreadable.
async fn close_open_drop(ctx: &AppContext, mac: &str, clock: &CycleClock) -> Result<Option<i64>, sqlx::Error> {
    let open: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT ID, Data_Disconnessione FROM Log_Disconnessioni_Muletti WHERE MAC_Address = ? AND Data_Riconnessione IS NULL \
         AND ID = (SELECT MAX(ID) FROM Log_Disconnessioni_Muletti WHERE MAC_Address = ?)",
    )
    .bind(mac)
    .bind(mac)
    .fetch_optional(&ctx.pool)
    .await?;
    let Some((id, dropped_at)) = open else { return Ok(None) };
    let seconds = dropped_at.as_deref().and_then(parse_iso).map(|at| (clock.now - at).num_seconds().max(1));
    sqlx::query("UPDATE Log_Disconnessioni_Muletti SET Data_Riconnessione = ?, Durata_Offline_Secondi = ? WHERE ID = ? AND Data_Riconnessione IS NULL")
        .bind(&clock.iso)
        .bind(seconds)
        .bind(id)
        .execute(&ctx.pool)
        .await?;
    Ok(seconds)
}

/// The cause written to the history and the log for a drop.
fn diagnosed_cause(asset: &Asset, p: &Probe, root_cause: &str, recent_flaps: usize, flapping: bool) -> String {
    if p.mobile {
        "📱 Mobilgerät: Standby / Normaler Ruhemodus (Energiesparen)".into()
    } else if root_cause == "GATEWAY_IP_HIJACK" {
        format!("🚨 Causa Caduta Rete: Conflitto IP con Gateway ({})", py_text(&asset.ip))
    } else if root_cause == "IP_CONFLICT" || p.ip_conflict != 0 {
        format!(
            "⚠️ Conflitto IP: MAC {} contende l'indirizzo {}",
            p.arp_mac.clone().filter(|m| !m.is_empty()).unwrap_or_else(|| "sconosciuto".into()),
            py_text(&asset.ip)
        )
    } else if flapping {
        format!("⚡ Instabile LAN-Verbindung: {recent_flaps} Wechsel in 5 Min (Kabel / Switch prüfen)")
    } else if root_cause == "AP_OVERLOAD_OR_FAULT" {
        format!("🚨 Kaskadierender Ausfall: Access Point '{}' überlastet / gestört", p.access_point)
    } else {
        "🔌 ICMP Ping Timeout (Netzwerkverbindung unterbrochen)".into()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn offline(
    ctx: &AppContext,
    flaps: &mut FlapHistory,
    asset: &Asset,
    p: &Probe,
    clock: &CycleClock,
    force_check: bool,
    host: &crate::host_identity::HostIdentity,
    results: &mut CycleResults,
) -> Result<(), sqlx::Error> {
    let fails = asset.fails + 1;
    let state = if presence::asset_goes_offline(fails, force_check, &p.previous) { "Disconnesso".to_string() } else { p.previous.clone() };
    if state == "Disconnesso" {
        results.offline += 1;
    }
    let drop = state == "Disconnesso" && p.previous != "Disconnesso";
    if !drop {
        sqlx::query(
            "UPDATE Asset_Hardware SET Stato_Connessione = ?, Fallimenti_Ping = ?, Ultimo_Ping = ?, Latenza_ms = 0.0, \
             Porta_Servizio_Stato = 'Inaktiv', Conflitto_IP_Rilevato = ? WHERE MAC_Address = ?",
        )
        .bind(&state)
        .bind(fails)
        .bind(&clock.iso)
        .bind(p.ip_conflict)
        .bind(&asset.mac)
        .execute(&ctx.pool)
        .await?;
        return Ok(());
    }

    let mut tx = ctx.pool.begin().await?;
    // compare-and-set: only the writer that sees the device go down logs the drop
    let changed = sqlx::query(
        "UPDATE Asset_Hardware SET Stato_Connessione = 'Disconnesso', Fallimenti_Ping = ?, Ultimo_Ping = ?, Latenza_ms = 0.0, \
         Porta_Servizio_Stato = 'Inaktiv', Conflitto_IP_Rilevato = ? \
         WHERE MAC_Address = ? AND COALESCE(NULLIF(Stato_Connessione, ''), 'Connesso') = ?",
    )
    .bind(fails)
    .bind(&clock.iso)
    .bind(p.ip_conflict)
    .bind(&asset.mac)
    .bind(&p.previous)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }

    let recent = if p.mobile { 0 } else { flaps.record(&asset.mac, clock.epoch) };
    let flapping = !p.mobile && correlation::is_flapping(recent);
    // since when it was online: unknown when Omnia never saw it answer since its last drop or
    // since it was added (then NULL and "—", never an invented time)
    let online_start = asset.online_since.as_deref().and_then(parse_iso);
    let seconds = online_start.map(|start| (clock.now - start).num_seconds().max(1));
    let duration = seconds.map(format_duration);
    let total = asset.disconnections + 1;
    sqlx::query(
        "UPDATE Asset_Hardware SET Tempo_Online_Pre_Errore = ?, Conteggio_Disconnessioni = ?, Ultima_Disconnessione = ?, \
         Connesso_Da = NULL WHERE MAC_Address = ?",
    )
    .bind(seconds)
    .bind(total)
    .bind(&clock.iso)
    .bind(&asset.mac)
    .execute(&mut *tx)
    .await?;

    let analysis = if p.mobile { None } else { Some(correlation::analyze_disconnection(&mut tx, host, &asset.mac).await?) };
    let root_cause = analysis.as_ref().and_then(|a| a.alert["root_cause"].as_str()).unwrap_or("").to_string();
    let cause = diagnosed_cause(asset, p, &root_cause, recent, flapping);
    sqlx::query(
        "INSERT INTO Log_Disconnessioni_Muletti (MAC_Address, Nome_Mezzo, Reparto_Corsia, IP_Address, MAC_AP, Nome_AP, \
         Data_Inizio_Online, Data_Disconnessione, Durata_Online_Secondi, Durata_Online_Formattata, Numero_Disconnessioni_Totali, \
         Causa_Rilevata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&asset.mac)
    .bind(&asset.name)
    .bind(&p.corridor)
    .bind(&asset.ip)
    .bind(&p.access_point)
    .bind(&p.access_point)
    .bind(online_start.map(isoformat))
    .bind(&clock.iso)
    .bind(seconds)
    .bind(&duration)
    .bind(total)
    .bind(&cause)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO Log_Rete_Terminali (MAC_Address, MAC_AP, Potenza_Segnale, Stato) VALUES (?, ?, -99, 'Disconnesso')")
        .bind(&asset.mac)
        .bind(&p.access_point)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    if let Some(analysis) = analysis {
        if analysis.broadcast {
            ctx.hub.publish(&json!({ "event": "alert", "data": &analysis.alert }).to_string());
        }
        results.alerts.push(analysis.alert);
    }
    let (name, ip) = (py_text(&asset.name), py_text(&asset.ip));
    let device = LogDevice { when: &clock.log, name: &name, ip: &ip, mac: &asset.mac, access_point: &p.access_point };
    let lang = log_language(ctx).await;
    append_log_line(drop_line(&lang, &device, &cause, duration.as_deref().zip(seconds), total), &lang).await;
    ctx.hub.publish(
        &json!({ "event": "device_disconnected", "data": {
            "nome": opt_json(&asset.name), "mac": asset.mac, "ip": opt_json(&asset.ip), "tipo_dispositivo": opt_json(&asset.kind),
            "is_mobile": p.mobile, "corsia": p.access_point, "tempo_online_pre_errore": duration, "durata_sec": seconds,
            "conteggio_disconnessioni": total, "causa_diagnosticata": cause, "is_flapping": flapping,
            "status": "Disconnesso", "stato": "Disconnesso", "timestamp": clock.iso,
        }})
        .to_string(),
    );
    ctx.hub.publish(
        &json!({ "event": "asset_status_change", "data": {
            "mac": asset.mac, "ip": opt_json(&asset.ip), "nome": opt_json(&asset.name), "status": "Disconnesso", "stato": "Disconnesso",
            "tipo_dispositivo": opt_json(&asset.kind), "is_mobile": p.mobile, "latenza_ms": 0.0, "rtt": 0.0, "timestamp": clock.iso,
        }})
        .to_string(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> LogDevice<'static> {
        LogDevice { when: "2026-01-02 03:04:05", name: "printer-01", ip: "192.0.2.5", mac: "AA:BB:CC:DD:EE:01", access_point: "AP-1" }
    }

    #[test]
    fn german_log_lines_keep_python_wording() {
        assert_eq!(
            drop_line("de", &device(), "Ping", Some(("1h", 3600)), 2),
            "[2026-01-02 03:04:05] VERBINDUNGSABBRUCH GERÄT: Gerät='printer-01' | IP=192.0.2.5 | MAC=AA:BB:CC:DD:EE:01 | \
             Bereich/AP='AP-1' | Diagnose: Ping | Online-Dauer vor Fehler: 1h (3600s) | Gesamte Verbindungsabbrüche: 2 Mal\n"
        );
        assert_eq!(
            reconnect_line("de", &device(), Some(4), None),
            "[2026-01-02 03:04:05] WIEDERVERBINDUNG GERÄT: Gerät='printer-01' | IP=192.0.2.5 | MAC=AA:BB:CC:DD:EE:01 | \
             Bereich/AP='AP-1' | Verbindung wiederhergestellt (Online) [Instabile Verbindung: 4 Wechsel in 5 Min].\n"
        );
        assert!(reconnect_line("de", &device(), None::<i64>, None).ends_with("(Online).\n"));
    }

    #[test]
    fn unknown_online_time_is_a_dash_and_the_offline_time_is_written_when_known() {
        let line = drop_line("en", &device(), "Ping", None, 1);
        assert!(line.contains(" | Online time before the failure: — | Total disconnections: 1 times\n"), "{line}");
        assert!(!line.contains("10m"), "no invented ten minutes: {line}");
        let back = reconnect_line("en", &device(), None::<i64>, Some(("2m 5s", 125)));
        assert!(back.ends_with("Connection restored (online) | Offline for: 2m 5s (125s).\n"), "{back}");
    }

    #[test]
    fn log_lines_follow_the_installation_language() {
        for (lang, dropped) in [("it", "DISPOSITIVO DISCONNESSO"), ("en", "DEVICE DISCONNECTED"), ("fr", "APPAREIL DÉCONNECTÉ"),
                                ("es", "DISPOSITIVO DESCONECTADO"), ("xx", "DISPOSITIVO DISCONNESSO")] {
            let lines = [drop_line(lang, &device(), "Ping", Some(("1h", 3600)), 2), reconnect_line(lang, &device(), Some(4), Some(("5m 0s", 300)))];
            assert!(lines[0].starts_with(&format!("[2026-01-02 03:04:05] {dropped}: ")), "{}", lines[0]);
            for line in &lines {
                assert!(line.contains(" | IP=192.0.2.5 | MAC=AA:BB:CC:DD:EE:01 | "), "{line}");
                assert!(!line.contains("Gerät") && !line.contains("Bereich") && line.ends_with('\n'), "{line}");
            }
        }
    }

    fn probe(asset: &Asset, ip_conflict: i64, arp_mac: Option<&str>) -> Probe {
        Probe {
            rtt: 0.0, service: "Inaktiv".into(), service_detail: String::new(), ip_conflict, arp_mac: arp_mac.map(str::to_string),
            corridor: String::new(), access_point: "AP-WLAN".into(), mobile: asset.is_mobile(), previous: asset.previous_state(),
        }
    }

    #[test]
    fn a_phone_with_a_private_wifi_address_sleeps_instead_of_failing() {
        // a phone typed as an industrial PC by hand: its address is a random one
        let row = json!({ "Nome": "phone-1", "Tipo_Dispositivo": "PC Industriale", "MAC_Address": "DA:A1:19:00:00:0C", "IP_Address": "192.0.2.157" });
        let phone = Asset::from_row(row.as_object().unwrap());
        assert!(phone.is_mobile());
        assert_eq!(diagnosed_cause(&phone, &probe(&phone, 0, None), "", 9, true), "📱 Mobilgerät: Standby / Normaler Ruhemodus (Energiesparen)");
    }

    #[test]
    fn drop_causes_in_priority_order() {
        let row = |kind: &str| json!({ "Nome": "Terminal 7", "Tipo_Dispositivo": kind, "MAC_Address": "a8:bb", "IP_Address": "10.0.0.7" });
        // a vendor (burned-in) address: "aa:" would be a private Wi-Fi address and count as mobile
        let tablet = Asset::from_row(row("Tablet").as_object().unwrap());
        let pc = Asset::from_row(row("PC").as_object().unwrap());
        let cause = |a: &Asset, conflict: i64, arp: Option<&str>, root: &str, flaps: usize, flapping: bool| {
            diagnosed_cause(a, &probe(a, conflict, arp), root, flaps, flapping)
        };
        assert_eq!(cause(&tablet, 1, None, "GATEWAY_IP_HIJACK", 9, true), "📱 Mobilgerät: Standby / Normaler Ruhemodus (Energiesparen)");
        assert_eq!(cause(&pc, 0, None, "GATEWAY_IP_HIJACK", 9, true), "🚨 Causa Caduta Rete: Conflitto IP con Gateway (10.0.0.7)");
        assert_eq!(cause(&pc, 0, None, "IP_CONFLICT", 0, false), "⚠️ Conflitto IP: MAC sconosciuto contende l'indirizzo 10.0.0.7");
        assert_eq!(cause(&pc, 1, Some("CC:DD"), "", 4, true), "⚠️ Conflitto IP: MAC CC:DD contende l'indirizzo 10.0.0.7");
        assert_eq!(cause(&pc, 0, None, "AP_OVERLOAD_OR_FAULT", 4, true), "⚡ Instabile LAN-Verbindung: 4 Wechsel in 5 Min (Kabel / Switch prüfen)");
        assert_eq!(cause(&pc, 0, None, "AP_OVERLOAD_OR_FAULT", 0, false), "🚨 Kaskadierender Ausfall: Access Point 'AP-WLAN' überlastet / gestört");
        assert_eq!(cause(&pc, 0, None, "", 0, false), "🔌 ICMP Ping Timeout (Netzwerkverbindung unterbrochen)");
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Official PDF reports (`/api/fleet/*/pdf`, `/api/reports/*`), ported from
//! src/routers/export_reports.py, and the security audit of src/routers/security_threats.py.
//! Each report gathers its data like Python and hands it to the shared typst template in
//! pdf_render.rs.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::pdf_render::{render_async, times, Cell, Column, Empty, Metric, Part, Report, Section};
use crate::py_compat::{float_repr, internal_server_error, py_display, py_str, round};
use crate::security_tools_routes::{grade, posture};
use crate::scope::Scope;
use crate::validation::dict_body;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value};

type Row = Map<String, Value>;

async fn company_name(ctx: &AppContext) -> String {
    py_str(&ctx.branding.get(&ctx.pool).await["company_name"])
}

/// The shared frame of every report (all of them A4 landscape, like `_get_base_css`).
async fn base(ctx: &AppContext, subtitle: impl Into<String>, doc_title: impl Into<String>) -> Report {
    let (generated, footer_time) = times();
    Report {
        company: company_name(ctx).await,
        subtitle: subtitle.into(),
        doc_title: doc_title.into(),
        landscape: true,
        generated,
        footer_time,
        ..Default::default()
    }
}

/// `row.get(key, default)`: the stored value as `str()` prints it, `None` for NULL.
fn get_or(row: &Row, key: &str, default: &str) -> String {
    row.get(key).map_or_else(|| default.to_string(), py_display)
}

/// `row.get(key, "-")`
fn get_or_dash(row: &Row, key: &str) -> String {
    get_or(row, key, "-")
}

/// Who filled in an evaluation: anonymous ones store no name (session 19l); rows from before carry
/// the old placeholders, printed the same way.
fn evaluation_operator(row: &Row) -> String {
    let operator = get_or(row, "Operatore", "");
    match operator.trim() {
        "" | "None" | "Anonym / Vor-Ort-Bediener" | "Bediener vor Ort" => "Anonimo".to_string(),
        _ => operator,
    }
}

fn today() -> String {
    chrono::Local::now().format("%d/%m/%Y").to_string()
}

fn file_date() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

fn small_mono(text: impl Into<String>) -> Cell {
    Cell { size: Some(7.2), ..Cell::mono(text) }
}

/// The PDF as a download, or Python's 500 when typst fails. Starlette sends headers as
/// Latin-1 and fails on anything else, so a filename outside it is a 500 there too.
async fn pdf_response(report: Report, filename: String) -> Response {
    let pdf = match render_async(report).await {
        Ok(pdf) => pdf,
        Err(e) => {
            tracing::error!("Error compiling PDF: {e}");
            return detail(StatusCode::INTERNAL_SERVER_ERROR, format!("PDF Generation Error: {e}"));
        }
    };
    attachment(pdf, &format!("attachment; filename=\"{filename}\"")).unwrap_or_else(internal_server_error)
}

/// The PDF as a download; None when the header cannot carry the disposition.
fn attachment(pdf: Vec<u8>, disposition: &str) -> Option<Response> {
    let latin1: Vec<u8> = disposition.chars().map(|c| u8::try_from(u32::from(c)).ok()).collect::<Option<_>>()?;
    let disposition = HeaderValue::from_bytes(&latin1).ok()?;
    Some(([(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")), (header::CONTENT_DISPOSITION, disposition)], pdf).into_response())
}

/// `export_inventory_pdf`
pub async fn inventory(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, MAC_Address, Stato_Connessione, Stato_Manutenzione \
         FROM Asset_Hardware a WHERE 1=1{} ORDER BY Nome ASC;",
        hw.sql
    );
    let rows = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await;
    let Ok(rows) = rows else { return internal_server_error() };
    let assets: Vec<Row> = rows.iter().map(row_to_object).collect();
    let mut online = 0;
    let table: Vec<Vec<Cell>> = assets
        .iter()
        .map(|a| {
            let is_online = crate::presence::asset_state_is_connected(a.get("Stato_Connessione").and_then(Value::as_str));
            if is_online {
                online += 1;
            }
            let maint = a.get("Stato_Manutenzione").and_then(Value::as_str).filter(|m| !m.is_empty()).unwrap_or("Operativo").to_string();
            let maint_badge = if maint == "Operativo" { "info" } else { "warning" };
            vec![
                Cell::mono(format!("#{}", get_or_dash(a, "ID"))),
                Cell::bold(get_or_dash(a, "Nome")),
                Cell::text(get_or_dash(a, "Tipo_Dispositivo")),
                Cell::text(get_or_dash(a, "Reparto")),
                Cell::mono(get_or_dash(a, "IP_Address")),
                Cell::mono(get_or_dash(a, "MAC_Address")).colored("#64748b"),
                if is_online { Cell::badge("Online", "success") } else { Cell::badge("Offline", "danger") },
                Cell::badge(maint, maint_badge),
            ]
        })
        .collect();
    let total = assets.len();
    let report = Report {
        metrics: vec![
            Metric { label: "Totale Dispositivi Censiti".into(), value: total.to_string(), accent: Some("#0284c7"), ..Default::default() },
            Metric { label: "Dispositivi Online".into(), value: online.to_string(), accent: Some("#16a34a"), color: Some("#16a34a"), ..Default::default() },
            Metric { label: "Dispositivi Offline".into(), value: (total - online).to_string(), accent: Some("#dc2626"), color: Some("#dc2626"), ..Default::default() },
            Metric { label: "Data Generazione".into(), value: today(), accent: Some("#6366f1"), size: Some(11.0), ..Default::default() },
        ],
        section_title: Some("Elenco Apparati Hardware & Risorse di Rete".into()),
        columns: vec![
            Column { title: "#", width: 5.0, align: None },
            Column { title: "Nome Dispositivo", width: 22.0, align: None },
            Column { title: "Tipo", width: 16.0, align: None },
            Column { title: "Reparto / Settore", width: 14.0, align: None },
            Column { title: "Indirizzo IP", width: 15.0, align: None },
            Column { title: "MAC Address", width: 14.0, align: None },
            Column { title: "Rete", width: 7.0, align: None },
            Column { title: "Stato", width: 7.0, align: None },
        ],
        rows: table,
        empty: Empty { text: "Nessun apparato hardware presente nell'inventario.".into(), color: "#64748b" },
        ..base(&ctx, "Inventario Ufficiale Hardware & Asset di Rete", "INVENTARIO HARDWARE").await
    };
    pdf_response(report, format!("hardware_inventar_{}.pdf", file_date())).await
}

fn no_events(text: &str) -> Empty {
    Empty { text: text.into(), color: "#16a34a" }
}

/// `export_maintenance_evaluations_pdf`
pub async fn evaluations(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let in_scope = scope.by_mac("MAC_Address");
    let sql = format!(
        "SELECT ID, Nome_Asset, MAC_Address, Tipo_Asset, Reparto, Operatore, Punteggio_Stabilita, Stato_Manutenzione, \
         Note_Problema, Data_Valutazione FROM Valutazioni_Operative_Hardware WHERE 1=1{} ORDER BY ID DESC",
        in_scope.sql
    );
    let rows = in_scope.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await;
    let Ok(rows) = rows else { return internal_server_error() };
    let evals: Vec<Row> = rows.iter().map(row_to_object).collect();
    // Python's sum() and "⭐" * score fail on anything but an integer score
    let scores: Option<Vec<i64>> = evals
        .iter()
        .map(|e| match e.get("Punteggio_Stabilita") {
            None => Some(4),
            Some(v) => v.as_i64(),
        })
        .collect();
    let Some(scores) = scores else { return internal_server_error() };
    let avg_score = if evals.is_empty() { "0".to_string() } else { float_repr(round(scores.iter().sum::<i64>() as f64 / evals.len() as f64, 1)) };
    let table = evals
        .iter()
        .zip(&scores)
        .map(|(e, &score)| {
            let status = get_or(e, "Stato_Manutenzione", "Operativo");
            let badge = match status.as_str() {
                "Operativo" | "Einsatzbereit" => "success",
                "In Riparazione" | "In Wartung" => "warning",
                _ => "danger",
            };
            vec![
                small_mono(format!("#{}", get_or(e, "ID", "None"))),
                small_mono(get_or_dash(e, "Data_Valutazione")),
                Cell::bold(get_or_dash(e, "Nome_Asset")),
                small_mono(get_or_dash(e, "MAC_Address")),
                Cell::text(get_or_dash(e, "Tipo_Asset")),
                Cell::text(get_or_dash(e, "Reparto")),
                Cell::text(evaluation_operator(e)),
                Cell::text(format!("{} ({score}/5)", "⭐".repeat(score.max(0) as usize))),
                Cell::badge(status, badge),
                Cell { size: Some(7.2), ..Cell::text(get_or_dash(e, "Note_Problema")) }.colored("#475569"),
            ]
        })
        .collect();
    let report = Report {
        metrics: vec![
            Metric { label: "Unità Hardware Valutate".into(), value: evals.len().to_string(), accent: Some("#0284c7"), ..Default::default() },
            Metric { label: "Efficienza Media Globale".into(), value: format!("{avg_score} / 5.0 ⭐"), accent: Some("#16a34a"), color: Some("#16a34a"), ..Default::default() },
            Metric { label: "Data Audit Ufficiale".into(), value: today(), accent: Some("#6366f1"), size: Some(11.0), ..Default::default() },
        ],
        section_title: Some("Protocolli di Valutazione Operativa & Collaudo".into()),
        columns: vec![
            Column { title: "#", width: 4.0, align: None },
            Column { title: "Data", width: 10.0, align: None },
            Column { title: "Dispositivo / Asset", width: 15.0, align: None },
            Column { title: "MAC Address", width: 13.0, align: None },
            Column { title: "Tipo", width: 11.0, align: None },
            Column { title: "Reparto", width: 11.0, align: None },
            Column { title: "Operatore", width: 10.0, align: None },
            Column { title: "Punteggio", width: 10.0, align: None },
            Column { title: "Stato", width: 9.0, align: None },
            Column { title: "Note Collaudo", width: 17.0, align: None },
        ],
        rows: table,
        empty: no_events("✓ Nessuna valutazione registrata. Tutti i dispositivi operano nei parametri standard."),
        ..base(&ctx, "Audit Efficienza Operativa & Manutenzione Hardware", "AUDIT EFFICIENZA HARDWARE").await
    };
    pdf_response(report, format!("hardware_effizienz_audit_{}.pdf", file_date())).await
}

/// `d.get(key, {})`; None where Python's `.get` on the value would fail.
fn sub_dict(d: &Row, key: &str) -> Option<Row> {
    match d.get(key) {
        None => Some(Row::new()),
        Some(Value::Object(map)) => Some(map.clone()),
        Some(_) => None,
    }
}

/// The items of `d.get(key, [])` as Python iterates them; None when it is not iterable.
fn py_items(d: &Row, key: &str) -> Option<Vec<Value>> {
    match d.get(key) {
        None => Some(Vec::new()),
        Some(Value::Array(items)) => Some(items.clone()),
        Some(Value::String(s)) => Some(s.chars().map(|c| Value::String(c.to_string())).collect()),
        Some(Value::Object(map)) => Some(map.keys().map(|k| Value::String(k.clone())).collect()),
        Some(_) => None,
    }
}

/// `", ".join(d.get(key, [])) or default`; None when an item is not a string.
fn joined(d: &Row, key: &str, default: &str) -> Option<String> {
    let items = py_items(d, key)?;
    let text = items.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?.join(", ");
    Some(if text.is_empty() { default.into() } else { text })
}

/// The `<li>` items of `d.get(key, [])`, or the default one when there are none.
fn bullet_items(d: &Row, key: &str, default: &str) -> Option<Vec<String>> {
    let items = py_items(d, key)?;
    Some(if items.is_empty() { vec![default.into()] } else { items.iter().map(py_display).collect() })
}

/// Python's NIS2 sections; None where Python raises on a malformed report (a 500).
fn nis2_sections(report: &Row, report_id: &str) -> Option<Vec<Section>> {
    let tech = sub_dict(report, "technical_indicators")?;
    let source_ips = joined(&tech, "suspicious_source_ips", "Nessun IP esterno ostile registrato")?;
    let macs = joined(&tech, "compromised_or_rogue_macs", "Nessun MAC rogue rilevato")?;
    let sectors = joined(&tech, "affected_sectors", "Rete Globale / Perimetro")?;
    let impact = sub_dict(report, "impact_assessment")?;
    let impact_items = bullet_items(&impact, "operational_impact", "Nessun disservizio operativo prolungato.")?;
    let actions = bullet_items(report, "mitigation_actions_taken", "Monitoraggio telemetrico e isolamento automatico attivi.")?;
    let detected = report.get("generated_at").map_or_else(|| chrono::Local::now().format("%d/%m/%Y %H:%M:%S").to_string(), py_display);
    let summary = get_or(report, "executive_summary", "Monitoraggio costante e controllo della sicurezza delle comunicazioni di rete.");
    let confidentiality = get_or(&impact, "data_confidentiality_status", "Nessuna esfiltrazione di dati aziendali accertata.");
    let labelled = |label: &str, value: Cell| Part::Paragraph { spans: vec![Cell::bold(label), Cell::text(" "), value] };
    let section = |title: &str, parts: Vec<Part>| Section { title: title.into(), parts };
    Some(vec![
        section("Sintesi Esecutiva dell'Incidente", vec![
            Part::Paragraph {
                spans: vec![
                    Cell::bold("Identificativo Scheda:"),
                    Cell::text(format!(" {report_id} \u{a0}|\u{a0} ")),
                    Cell::bold("Data Rilevamento:"),
                    Cell::text(format!(" {detected}")),
                ],
            },
            Part::Paragraph { spans: vec![Cell::text(summary)] },
        ]),
        section("Indicatori Tecnici di Compromissione (IoC)", vec![
            labelled("Indirizzi IP Sorgente Sospetti:", Cell::mono(source_ips)),
            labelled("Indirizzi MAC Rilevati:", Cell::mono(macs)),
            labelled("Aree / Settori Coinvolti:", Cell::text(sectors)),
        ]),
        section("Valutazione Impatto e Rischi Operativi", vec![
            Part::Paragraph { spans: vec![Cell::bold("Impatto Operativo Rilevato:")] },
            Part::List { items: impact_items },
            labelled("Valutazione Riservatezza / Perdita Dati:", Cell::text(confidentiality)),
        ]),
        section("Misure di Mitigazione e Risoluzione Adottate", vec![Part::List { items: actions }]),
    ])
}

/// `export_nis2_incident_report_pdf`: the report comes from the client as a JSON object.
pub async fn nis2(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let report = match dict_body(&body) {
        Ok(report) => report,
        Err(response) => return response,
    };
    let report_id = get_or(&report, "report_id", "OMNIA-NIS2-INCIDENT");
    let level = report.get("incident_level").cloned().unwrap_or_else(|| Value::from("ELEVATED"));
    let level_badge = match level.as_str() {
        Some("CRITICAL" | "HIGH") => "danger",
        Some("ELEVATED") => "warning",
        _ => "info",
    };
    let Some(sections) = nis2_sections(&report, &report_id) else { return internal_server_error() };
    let report = Report {
        badges: vec![
            Cell::badge("🇪🇺 EU NIS2 Directive Compliant (Art. 21/23)", "success"),
            Cell::badge("🛡️ ISO/IEC 27001:2022 (A.12.4 & A.16)", "info"),
            Cell::badge(format!("Livello Allarme: {}", py_display(&level)), level_badge),
        ],
        sections,
        ..base(&ctx, "Scheda Ufficiale di Notifica Incidente NIS2 (Art. 21 & 23)", "SCHEDA NOTIFICA INCIDENTE NIS2").await
    };
    pdf_response(report, format!("{report_id}.pdf")).await
}

fn severity_color(severity: &str) -> &'static str {
    match severity {
        "CRITICAL" => "#dc2626",
        "HIGH" => "#ea580c",
        _ => "#0284c7",
    }
}

fn threat_row(t: &Row) -> Vec<Cell> {
    let severity = get_or(t, "severity", "MEDIUM").to_uppercase();
    let color = severity_color(&severity);
    vec![
        Cell { size: Some(8.0), ..Cell::mono(get_or(t, "created_at", "")) },
        Cell::bold(severity).colored(color),
        Cell::bold(get_or(t, "threat_type", "")),
        Cell::mono(get_or(t, "source_ip", "")).with_sub(get_or(t, "source_mac", "")),
        Cell::text(get_or(t, "hostname", "N/D")),
        Cell::text(get_or(t, "details", "")),
        Cell { size: Some(7.5), ..Cell::badge(get_or(t, "defense_action", "none"), "neutral") },
    ]
}

/// The metric cards of the security audit: posture score, devices, threat events.
fn security_metrics(score: &Value, total_assets: i64, active_assets: i64, total_threats: usize, critical: usize) -> Vec<Metric> {
    let (grade_letter, _, color) = grade(score["score"].as_i64().unwrap_or(100));
    let metric = |label: &str, value: String, color: Option<&'static str>| Metric { label: label.into(), value, color, size: Some(15.0), ..Default::default() };
    vec![
        Metric {
            accent: Some(color),
            suffix: Some(format!("(Grado {grade_letter})")),
            ..metric("Security Posture Score", format!("{}/100", py_display(&score["score"])), Some(color))
        },
        metric("Dispositivi Mappati", total_assets.to_string(), None),
        metric("Dispositivi Online", active_assets.to_string(), Some("#0284c7")),
        metric("Eventi Minaccia", total_threats.to_string(), Some(if total_threats > 0 { "#dc2626" } else { "#16a34a" })),
        metric("Attacchi Critici Bloccati", critical.to_string(), Some(if critical > 0 { "#dc2626" } else { "#64748b" })),
    ]
}

/// Python's single try block answers every failure with this 500.
fn security_report_failed(e: impl std::fmt::Display) -> Response {
    tracing::error!("Failed to generate security audit PDF: {e}");
    detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Error generating PDF report: {e}"))
}

/// `export_security_audit_pdf` (`/api/security/report/pdf`)
pub async fn security_audit(State(ctx): State<AppContext>) -> Response {
    let score = posture(&ctx).await;
    let company = company_name(&ctx).await;
    let pool = &ctx.pool;
    let data = async {
        let count = |sql: &'static str| async move { sqlx::query_as::<_, (i64,)>(sql).fetch_one(pool).await.map(|r| r.0) };
        let total = count("SELECT COUNT(*) as total FROM Asset_Hardware").await?;
        let active = count("SELECT COUNT(*) as active FROM Asset_Hardware WHERE Stato_Connessione = 'Connesso'").await?;
        let threats = sqlx::query(
            "SELECT threat_type, source_ip, source_mac, hostname, severity, details, status, defense_action, created_at \
             FROM Network_Threats ORDER BY id DESC LIMIT 50",
        )
        .fetch_all(pool)
        .await?;
        Ok::<_, sqlx::Error>((total, active, threats))
    };
    let (total_assets, active_assets, rows) = match data.await {
        Ok(data) => data,
        Err(e) => return security_report_failed(e),
    };
    let threats: Vec<Row> = rows.iter().map(row_to_object).collect();
    let critical = threats.iter().filter(|t| get_or(t, "severity", "").to_uppercase() == "CRITICAL").count();
    let (generated_time, _) = times();
    let report = Report {
        company: company.clone(),
        subtitle: "Report di Audit di Sicurezza & Telemetria Minacce".into(),
        doc_title: "SECURITY AUDIT & NETWORK TELEMETRY".into(),
        stamp: Some("DOCUMENTO RISERVATO".into()),
        landscape: true,
        footer_time: generated_time,
        metrics: security_metrics(&score, total_assets, active_assets, threats.len(), critical),
        section_title: Some("Registro Attività Ostili & Intrusioni Rilevate".into()),
        plain_columns: true,
        columns: vec![
            Column { title: "Data / Ora", width: 14.0, align: None },
            Column { title: "Gravità", width: 8.0, align: None },
            Column { title: "Tipo Minaccia", width: 18.0, align: None },
            Column { title: "IP / MAC Sorgente", width: 16.0, align: None },
            Column { title: "Host Dispositivo", width: 12.0, align: None },
            Column { title: "Dettagli Evento", width: 22.0, align: None },
            Column { title: "Difesa", width: 10.0, align: None },
        ],
        rows: threats.iter().map(threat_row).collect(),
        empty: no_events("✓ Nessuna minaccia o violazione di rete rilevata nel periodo di audit."),
        ..Default::default()
    };
    let pdf = match render_async(report).await {
        Ok(pdf) => pdf,
        Err(e) => return security_report_failed(e),
    };
    let disposition = download_disposition(&format!("Security_Audit_Report_{}.pdf", company.replace(' ', "_")));
    attachment(pdf, &disposition).unwrap_or_else(internal_server_error)
}

/// `Content-Disposition` of a download named after user text (the company name): an ASCII name
/// for old clients plus the exact name as UTF-8 (RFC 6266). Python sent the name as Latin-1 and
/// failed with a 500 on anything else, a Polish or Greek company name included (security test
/// 2026-11-17, B25).
fn download_disposition(name: &str) -> String {
    const EXACT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'.').remove(b'_').remove(b'-');
    let ascii: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' }).collect();
    if ascii == name {
        return format!("attachment; filename=\"{name}\"");
    }
    let exact = percent_encoding::utf8_percent_encode(name, EXACT);
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{exact}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn any_company_name_gives_a_valid_download_header() {
        assert_eq!(download_disposition("Security_Audit_Report_Acme.pdf"), "attachment; filename=\"Security_Audit_Report_Acme.pdf\"");
        assert_eq!(
            download_disposition("Security_Audit_Report_Łódź_Sp._z_o.o..pdf"),
            "attachment; filename=\"Security_Audit_Report___d__Sp._z_o.o..pdf\"; filename*=UTF-8''Security_Audit_Report_%C5%81%C3%B3d%C5%BA_Sp._z_o.o..pdf"
        );
        for name in ["Città", "a\r\nX-Injected: 1", "\"quoted\"; filename=evil.exe", "Sicurezza 🛡️ SpA", "Ελληνικά"] {
            let header = download_disposition(&format!("Security_Audit_Report_{name}.pdf"));
            assert!(HeaderValue::from_str(&header).is_ok(), "{name:?}: {header}");
            assert_eq!(header.matches('"').count(), 2, "{name:?}: {header}");
            assert!(attachment(Vec::new(), &header).is_some(), "{name:?}");
        }
    }

    #[test]
    fn anonymous_evaluations_print_anonimo_and_names_stay() {
        let row = |op: Value| -> Row { [("Operatore".to_string(), op)].into_iter().collect() };
        for anonymous in [json!(""), json!("  "), Value::Null, json!("Anonym / Vor-Ort-Bediener"), json!("Bediener vor Ort")] {
            assert_eq!(evaluation_operator(&row(anonymous.clone())), "Anonimo", "{anonymous}");
        }
        assert_eq!(evaluation_operator(&Row::new()), "Anonimo");
        assert_eq!(evaluation_operator(&row(json!("mario"))), "mario");
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Network printers (`/api/printers/*`), ported from src/routers/printers.py and
//! src/core/network_printer.py: inventory list, socket reachability check, terminal
//! pairing, RAW (port 9100) print jobs with their audit log, recent jobs.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::{bind_values, row_to_object};
use crate::py_compat::{self, internal_server_error};
use crate::scope::Scope;
use crate::validation::{optional, parse_body, parse_params, required, text, Field};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::io::Write;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

pub(crate) const RAW_PORT: i64 = 9100;
const STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const PRINT_TIMEOUT: Duration = Duration::from_secs(3);
static HOSTNAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_\-\.]+$").unwrap());
/// The Asset_Hardware rows the printer list shows: printers by device type or name.
pub(crate) const PRINTER_MATCH: &str = "(Tipo_Dispositivo LIKE '%Stampante%' OR Tipo_Dispositivo LIKE '%Drucker%' OR Tipo_Dispositivo LIKE '%Zebra%' \
     OR Nome LIKE '%Stampante%' OR Nome LIKE '%Zebra%' OR Nome LIKE '%Drucker%')";

const PAIRING_FIELDS: [Field; 5] = [
    required("terminal_identifier"),
    required("printer_name"),
    required("printer_ip"),
    Field::int("printer_port").or("9100").nullable(),
    required("printer_model").or("\"\"").nullable(),
];
const PRINT_FIELDS: [Field; 10] = [
    optional("printer_ip"),
    Field::int("printer_port").or("9100").nullable(),
    optional("printer_name"),
    optional("terminal_identifier"),
    // a missing job type still prints a barcode label; the stored type is a neutral code (session 20c)
    required("job_type").or("\"barcode_label\"").nullable(),
    optional("raw_content"),
    optional("label_title"),
    optional("barcode_data"),
    optional("subtitle"),
    optional("operator"),
];

/// `is_valid_printer_host`: an IP address, or a plain hostname of at most 255 characters.
fn is_valid_host(host: &str) -> bool {
    let clean = host.trim();
    !clean.is_empty() && (clean.parse::<IpAddr>().is_ok() || (HOSTNAME.is_match(clean) && clean.chars().count() <= 255))
}

/// Socket errors worded like Python's `str(OSError)`.
pub(crate) fn python_error(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock {
        return "timed out".into();
    }
    match e.raw_os_error() {
        Some(code) => {
            let text = e.to_string();
            let description = text.split(" (os error").next().unwrap_or(&text);
            format!("[Errno {code}] {description}")
        }
        None => e.to_string(),
    }
}

/// Test servers (debug builds only) may set this to reach the stand-in printers on 127.0.0.x.
#[cfg(debug_assertions)]
fn loopback_printers_allowed() -> bool {
    std::env::var_os("OMNIA_TEST_LOOPBACK_PRINTERS").is_some()
}
#[cfg(not(debug_assertions))]
fn loopback_printers_allowed() -> bool {
    false
}

/// Never this machine: raw bytes sent to 127.0.0.1:8000 would arrive as a local-console
/// HTTP request, which needs no session (access_control::is_local_console). Connects only
/// to the addresses checked here, so DNS cannot swap them in between.
pub(crate) fn connect(host: &str, port: i64, timeout: Duration) -> std::io::Result<TcpStream> {
    let port = u16::try_from(port).map_err(|_| std::io::Error::other("port must be 0-65535."))?;
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last = std::io::Error::other("getaddrinfo returns an empty list");
    for addr in addrs {
        if crate::network_audit::forbidden_target(&addr.ip()) && !loopback_printers_allowed() {
            last = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "loopback and link-local printers are not allowed");
            continue;
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn elapsed_ms(start: Instant) -> f64 {
    py_compat::round(start.elapsed().as_secs_f64() * 1000.0, 2)
}

fn check_printer(ip: &str, port: i64) -> Value {
    let clean = ip.trim();
    if !is_valid_host(clean) {
        return json!({ "online": false, "error": "Indirizzo IP o host non valido", "latency_ms": 0 });
    }
    let start = Instant::now();
    match connect(clean, port, STATUS_TIMEOUT) {
        Ok(_) => json!({
            "online": true, "ip": clean, "port": port, "latency_ms": elapsed_ms(start),
            "protocol": if port == RAW_PORT { "RAW Socket / JetDirect".to_string() } else { format!("Port {port}") },
        }),
        Err(e) => json!({ "online": false, "ip": clean, "port": port, "latency_ms": elapsed_ms(start), "error": python_error(&e) }),
    }
}

pub async fn list_printers(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT a.ID, a.Nome, a.Tipo_Dispositivo, a.Reparto, a.MAC_Address, a.IP_Address, a.Stato_Connessione, a.Latenza_ms, a.Note, \
         (SELECT COUNT(*) FROM Asset_Hardware WHERE Stampante_IP = a.IP_Address) as terminali_associati FROM Asset_Hardware a \
         WHERE {PRINTER_MATCH}{} ORDER BY a.Reparto ASC, a.Nome ASC",
        hw.sql
    );
    match hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await {
        Ok(rows) => {
            let printers: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
            Json(json!({ "status": "success", "count": printers.len(), "printers": printers })).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

pub async fn printer_status(Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &[required("ip"), Field::int("port").or("9100")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let (ip, port) = (text(&query, "ip"), query["port"].as_i64().unwrap_or(RAW_PORT));
    let result = tokio::task::spawn_blocking(move || check_printer(&ip, port)).await.unwrap_or_else(|_| json!({}));
    let mut body = Map::new();
    body.insert("status".into(), json!("success"));
    body.insert("result".into(), result.clone());
    if let Value::Object(fields) = result {
        body.extend(fields);
    }
    Json(body).into_response()
}

/// The printer of a terminal the scope reaches (the department fallback stays in the scope too).
async fn pairing_for(ctx: &AppContext, scope: &Scope, identifier: &str) -> Result<Option<Map<String, Value>>, sqlx::Error> {
    let id = identifier.trim();
    if id.is_empty() {
        return Ok(None);
    }
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stampante_Associata, Stampante_IP, Stampante_Porta, \
         Stampante_Modello FROM Asset_Hardware a WHERE (MAC_Address = ? OR IP_Address = ? OR Nome = ?){} LIMIT 1",
        hw.sql
    );
    let Some(term) = hw
        .bind(sqlx::query(&sql).bind(id.to_uppercase()).bind(id).bind(id))
        .fetch_optional(&ctx.pool)
        .await?
        .map(|r| row_to_object(&r))
    else {
        return Ok(None);
    };
    let get = |k: &str| term.get(k).cloned().unwrap_or(Value::Null);
    let truthy = |v: &Value| !(v.is_null() || v.as_str() == Some("") || v.as_i64() == Some(0));
    let or = |v: Value, default: Value| if truthy(&v) { v } else { default };
    let mut pairing = Map::new();
    pairing.insert("terminal_id".into(), get("ID"));
    pairing.insert("terminal_name".into(), get("Nome"));
    pairing.insert("terminal_ip".into(), get("IP_Address"));
    pairing.insert("terminal_mac".into(), get("MAC_Address"));
    let printer_ip = get("Stampante_IP");
    if truthy(&printer_ip) {
        pairing.insert("department".into(), get("Reparto"));
        let fallback_name = json!(format!("Stampante LAN {}", printer_ip.as_str().unwrap_or("")));
        pairing.insert("paired_printer_name".into(), or(get("Stampante_Associata"), fallback_name));
        pairing.insert("paired_printer_ip".into(), printer_ip);
        pairing.insert("paired_printer_port".into(), or(get("Stampante_Porta"), json!(RAW_PORT)));
        pairing.insert("paired_printer_model".into(), or(get("Stampante_Modello"), json!("")));
        pairing.insert("is_direct_pairing".into(), json!(true));
        return Ok(Some(pairing));
    }
    let dept = get("Reparto").as_str().unwrap_or("").to_string();
    let sql = format!(
        "SELECT Nome, IP_Address FROM Asset_Hardware a WHERE (Tipo_Dispositivo LIKE '%Stampante%' OR Tipo_Dispositivo LIKE '%Drucker%' \
         OR Nome LIKE '%Zebra%' OR Nome LIKE '%Stampante%') AND Reparto = ? AND IP_Address != '' AND IP_Address IS NOT NULL{} ORDER BY ID ASC LIMIT 1",
        hw.sql
    );
    let mut query = sqlx::query_as::<_, (Option<String>, Option<String>)>(&sql).bind(&dept);
    for value in &hw.binds {
        query = query.bind(value);
    }
    let printer = query.fetch_optional(&ctx.pool).await?;
    let Some((name, ip)) = printer else {
        return Ok(None);
    };
    pairing.insert("department".into(), json!(dept));
    pairing.insert("paired_printer_name".into(), json!(name));
    pairing.insert("paired_printer_ip".into(), json!(ip));
    pairing.insert("paired_printer_port".into(), json!(RAW_PORT));
    pairing.insert("paired_printer_model".into(), json!(""));
    pairing.insert("is_direct_pairing".into(), json!(false));
    Ok(Some(pairing))
}

pub async fn get_pairing(State(ctx): State<AppContext>, scope: Scope, Path(identifier): Path<String>) -> Response {
    match pairing_for(&ctx, &scope, &identifier).await {
        Ok(Some(pairing)) => {
            let mut body = Map::new();
            body.insert("status".into(), json!("success"));
            body.insert("paired".into(), json!(true));
            body.insert("printer_ip".into(), pairing.get("paired_printer_ip").cloned().unwrap_or(Value::Null));
            body.insert("printer_name".into(), pairing.get("paired_printer_name").cloned().unwrap_or(Value::Null));
            body.insert("printer_port".into(), pairing.get("paired_printer_port").cloned().unwrap_or(json!(RAW_PORT)));
            body.insert("pairing".into(), Value::Object(pairing.clone()));
            body.extend(pairing);
            Json(body).into_response()
        }
        Ok(None) => detail(StatusCode::NOT_FOUND, format!("Nessuna associazione trovata per il terminale '{identifier}'")),
        Err(_) => internal_server_error(),
    }
}

pub async fn set_pairing(State(ctx): State<AppContext>, scope: Scope, body: Bytes) -> Response {
    let p = match parse_body(&body, &PAIRING_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let ident = text(&p, "terminal_identifier").trim().to_string();
    let hw = scope.hardware("a");
    let sql = format!("SELECT ID, Nome, MAC_Address FROM Asset_Hardware a WHERE (MAC_Address = ? OR ID = ? OR Nome = ?){}", hw.sql);
    let mut query = sqlx::query_as(&sql).bind(ident.to_uppercase()).bind(&ident).bind(&ident);
    for value in &hw.binds {
        query = query.bind(value);
    }
    let row: Option<(i64, Option<String>, Option<String>)> =
        match query.fetch_optional(&ctx.pool).await
        {
            Ok(row) => row,
            Err(_) => return internal_server_error(),
        };
    let Some((id, name, mac)) = row else {
        return detail(StatusCode::NOT_FOUND, format!("Terminal '{ident}' not found in inventory."));
    };
    let port = p["printer_port"].as_i64().filter(|n| *n != 0).unwrap_or(RAW_PORT);
    let model = text(&p, "printer_model");
    let values = vec![json!(text(&p, "printer_name").trim()), json!(text(&p, "printer_ip").trim()), json!(port), json!(model), json!(id)];
    let sql = "UPDATE Asset_Hardware SET Stampante_Associata = ?, Stampante_IP = ?, Stampante_Porta = ?, Stampante_Modello = ? WHERE ID = ?";
    if bind_values(sqlx::query(sql), &values).execute(&ctx.pool).await.is_err() {
        return internal_server_error();
    }
    // Python prints the port as received (None when null)
    let shown_port = match &p["printer_port"] {
        Value::Null => "None".to_string(),
        other => other.to_string(),
    };
    Json(json!({
        "status": "success",
        "message": format!(
            "Terminal '{}' successfully associated with network printer {} ({}:{})",
            name.unwrap_or_else(|| "None".into()), text(&p, "printer_name"), text(&p, "printer_ip"), shown_port
        ),
        "terminal_mac": mac,
    }))
    .into_response()
}

fn zpl_label(title: &str, barcode: &str, subtitle: &str, terminal: &str, operator: &str) -> String {
    let date = chrono::Local::now().format("%d/%m/%Y %H:%M:%S");
    let terminal = if terminal.is_empty() { "N/A" } else { terminal };
    let operator = if operator.is_empty() { "Non specificato" } else { operator };
    format!(
        "^XA\n^PW800\n^LL500\n^FO40,30^A0N,38,36^FD{title}^FS\n^FO40,75^A0N,24,22^FD{subtitle}^FS\n^FO40,110^GB720,2,2^FS\n\
         ^FO60,140^BY3,3,100^BCN,100,Y,N,N^FD{barcode}^FS\n^FO40,290^GB720,2,2^FS\n^FO40,310^A0N,22,20^FDTerminale: {terminal}^FS\n\
         ^FO40,340^A0N,22,20^FDOperatore: {operator}^FS\n^FO40,370^A0N,20,18^FDData/Ora: {date}^FS\n\
         ^FO40,400^A0N,18,16^FDOmnia Network Enterprise Industrial Print System^FS\n^XZ"
    )
}

fn text_ticket(title: &str, rows: &[(&str, String)], terminal: &str) -> String {
    let mut lines = vec![
        "==================================================".to_string(),
        format!("       {}       ", title.to_uppercase()),
        "          OMNIA NETWORK ENTERPRISE PRINT          ".to_string(),
        "==================================================".to_string(),
        format!("Data/Ora:     {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S")),
        format!("Terminale:    {}", if terminal.is_empty() { "Locale" } else { terminal }),
        "--------------------------------------------------".to_string(),
    ];
    lines.extend(rows.iter().map(|(k, v)| format!("{k:<20}: {v}")));
    lines.push("==================================================".into());
    lines.push("\n\n\n\n".into());
    lines.join("\n")
}

struct PrintJob {
    host: String,
    port: i64,
    content: Vec<u8>,
    job_type: String,
    terminal_name: String,
    terminal_mac: String,
    printer_name: String,
}

/// `send_network_print_job`: send, then record the attempt in Log_Stampe_Rete.
async fn send_job(ctx: &AppContext, job: PrintJob) -> Value {
    let clean = job.host.trim().to_string();
    if !is_valid_host(&clean) {
        return json!({ "success": false, "error": format!("Invalid printer IP or host: '{clean}'") });
    }
    let printer_name = if job.printer_name.is_empty() { format!("Stampante LAN ({clean})") } else { job.printer_name.clone() };
    let (host, port, content) = (clean.clone(), job.port, job.content.clone());
    let (success, elapsed, error) = tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let result = connect(&host, port, PRINT_TIMEOUT).and_then(|mut stream| {
            stream.set_write_timeout(Some(PRINT_TIMEOUT))?;
            stream.write_all(&content)
        });
        (result.is_ok(), elapsed_ms(start), result.err().map(|e| python_error(&e)))
    })
    .await
    .unwrap_or((false, 0.0, Some("worker failed".into())));
    let bytes = if success { job.content.len() } else { 0 };
    let (status, detail_text) = if success {
        ("Sent".to_string(), format!("Successfully transmitted {} bytes over network socket.", job.content.len()))
    } else {
        ("Connection Error".to_string(), format!("Unable to connect to network printer ({clean}:{}): {}", job.port, error.unwrap_or_default()))
    };
    let logged = sqlx::query(
        "INSERT INTO Log_Stampe_Rete (Terminale_Nome, Terminale_IP, Terminale_MAC, Stampante_Nome, Stampante_IP, Stampante_Porta, \
         Tipo_Lavoro, Byte_Inviati, Latenza_ms, Stato, Dettaglio) VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&job.terminal_name)
    .bind(&job.terminal_mac)
    .bind(&printer_name)
    .bind(&clean)
    .bind(job.port)
    .bind(&job.job_type)
    .bind(bytes as i64)
    .bind(elapsed)
    .bind(&status)
    .bind(&detail_text)
    .execute(&ctx.pool)
    .await;
    if let Err(e) = logged {
        tracing::error!("[NetworkPrinter] Error inserting print job log: {e}");
    }
    json!({
        "success": success, "bytes_sent": bytes, "latency_ms": elapsed, "printer_ip": clean, "printer_port": job.port,
        "status": status, "detail": detail_text,
    })
}

pub async fn network_print(State(ctx): State<AppContext>, scope: Scope, body: Bytes) -> Response {
    let p = match parse_body(&body, &PRINT_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let terminal_id = text(&p, "terminal_identifier");
    let mut ip = text(&p, "printer_ip");
    let mut port = p["printer_port"].as_i64().filter(|n| *n != 0).unwrap_or(RAW_PORT);
    let mut name = Some(text(&p, "printer_name")).filter(|n| !n.is_empty()).unwrap_or_else(|| "Network Printer".into());
    let terminal = if terminal_id.is_empty() { "Terminal".to_string() } else { terminal_id.clone() };
    if ip.is_empty() && !terminal_id.is_empty() {
        let pairing = match pairing_for(&ctx, &scope, &terminal_id).await {
            Ok(p) => p,
            Err(_) => return internal_server_error(),
        };
        match pairing.filter(|pr| pr.get("paired_printer_ip").and_then(Value::as_str).is_some_and(|s| !s.is_empty())) {
            Some(pr) => {
                ip = pr["paired_printer_ip"].as_str().unwrap_or("").to_string();
                port = pr.get("paired_printer_port").and_then(Value::as_i64).filter(|n| *n != 0).unwrap_or(RAW_PORT);
                if let Some(n) = pr.get("paired_printer_name").and_then(Value::as_str).filter(|n| !n.is_empty()) {
                    name = n.to_string();
                }
            }
            None => {
                return detail(
                    StatusCode::BAD_REQUEST,
                    format!("No network printer paired with terminal '{terminal_id}' and no IP provided."),
                )
            }
        }
    }
    if ip.is_empty() {
        return detail(StatusCode::BAD_REQUEST, "Network printer IP address not specified.");
    }
    let job_type = text(&p, "job_type");
    let raw = text(&p, "raw_content");
    let content = if !raw.is_empty() {
        raw
    } else if ["barcode_label", "Etichetta Barcode", "test_page"].contains(&job_type.as_str()) {
        let barcode_given = text(&p, "barcode_data");
        let title = Some(text(&p, "label_title"))
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| format!("Package / Item {}", if barcode_given.is_empty() { "TEST-01" } else { &barcode_given }));
        let requested_port = p["printer_port"].as_i64().filter(|n| *n != 0).unwrap_or(RAW_PORT);
        let barcode = if barcode_given.is_empty() {
            format!("OMNIA-{requested_port}-{}", if terminal_id.is_empty() { "TERM" } else { &terminal_id })
        } else {
            barcode_given
        };
        let subtitle = Some(text(&p, "subtitle")).filter(|s| !s.is_empty()).unwrap_or_else(|| format!("Sent from {terminal} via LAN"));
        let operator = Some(text(&p, "operator")).filter(|o| !o.is_empty()).unwrap_or_else(|| "Omnia Operator".into());
        zpl_label(&title, &barcode, &subtitle, &terminal, &operator)
    } else {
        let title = Some(text(&p, "label_title")).filter(|t| !t.is_empty()).unwrap_or_else(|| "OMNIA LOGISTICS TICKET".into());
        let job = if job_type.is_empty() { "Direct Print".to_string() } else { job_type.clone() };
        let operator = Some(text(&p, "operator")).filter(|o| !o.is_empty()).unwrap_or_else(|| "Operator".into());
        text_ticket(&title, &[("Status", "Validated".into()), ("Terminal", terminal.clone()), ("Job", job), ("Operator", operator)], &terminal)
    };
    let job = PrintJob {
        host: ip.clone(),
        port,
        content: content.into_bytes(),
        job_type: if job_type.is_empty() { "Network Print".into() } else { job_type },
        terminal_name: terminal.clone(),
        terminal_mac: if terminal_id.contains(':') { terminal_id } else { String::new() },
        printer_name: name.clone(),
    };
    let result = send_job(&ctx, job).await;
    if result["success"] != json!(true) {
        let reason = match result.get("detail") {
            Some(Value::String(d)) => d.clone(),
            _ => "None".into(),
        };
        return Json(json!({
            "status": "warning",
            "message": format!("Connection to printer {name} ({ip}:{port}) failed: {reason}"),
            "result": result,
        }))
        .into_response();
    }
    Json(json!({
        "status": "success",
        "message": format!("Data sent successfully to network printer {name} ({ip}:{port})!"),
        "result": result,
    }))
    .into_response()
}

pub async fn recent_jobs(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &[Field::int("limit").or("30")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let limit = query["limit"].as_i64().unwrap_or(30);
    // a restricted scope sees the jobs of the terminals it reaches
    let in_scope = scope.by_mac_or_ip("Terminale_MAC", "Terminale_IP");
    let sql = format!(
        "SELECT ID, Terminale_Nome, Terminale_IP, Terminale_MAC, Stampante_Nome, Stampante_IP, Stampante_Porta, Tipo_Lavoro, \
         Byte_Inviati, Latenza_ms, Stato, Dettaglio, Timestamp FROM Log_Stampe_Rete WHERE 1=1{} ORDER BY ID DESC LIMIT ?",
        in_scope.sql
    );
    match in_scope.bind(sqlx::query(&sql)).bind(limit).fetch_all(&ctx.pool).await {
        Ok(rows) => {
            let jobs: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
            Json(json!({ "status": "success", "count": jobs.len(), "jobs": jobs })).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_check_matches_python() {
        assert!(is_valid_host("192.168.50.50") && is_valid_host("zebra-01.local") && is_valid_host("::1"));
        assert!(!is_valid_host("") && !is_valid_host("bad host") && !is_valid_host("a;b"));
    }

    #[test]
    fn os_errors_read_like_python() {
        // ECONNREFUSED has a different number on Linux and macOS (Windows words it differently)
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let code = if cfg!(target_os = "macos") { 61 } else { 111 };
            let refused = std::io::Error::from_raw_os_error(code);
            assert_eq!(python_error(&refused), format!("[Errno {code}] Connection refused"));
        }
        assert_eq!(python_error(&std::io::Error::from(std::io::ErrorKind::TimedOut)), "timed out");
    }
}

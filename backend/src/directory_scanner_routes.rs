// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Directory, upload, URL and endpoint malware scans (`/api/security/*`), ported
//! from src/routers/directory_scanner.py. Quarantine is hardened (ADR-005): administrators
//! only, never a system, configuration or Omnia file, and only files the scanner flags.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::malware_engine::{self, Engine, Session};
use crate::malware_signatures;
use crate::network_audit::{local_audit, url_audit};
use crate::scan_alerts;
use crate::server_msg::{Logs, Msg};
use crate::validation::{optional, parse_body, parse_params, required, text, Field, Kind};
use axum::body::Bytes;
use axum::extract::{Multipart, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const SANDBOX_DIR: &str = "data/scans_sandbox";
const QUARANTINE_DIR: &str = ".omnia_quarantine";
const MAX_EXTENSION_SAMPLE: usize = 1500;
const MAX_SCANNED_FILES: usize = 2000;
/// Browser uploads are streamed to disk and refused past this total (Python had no limit).
pub const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;
const ENDPOINT_TIMEOUT: Duration = Duration::from_millis(2500);
const DEFAULT_EXTENSIONS: [&str; 10] = [".exe", ".sh", ".py", ".bin", ".elf", ".dll", ".php", ".js", ".bat", ".zip"];
/// System folders a quarantine must never empty.
const PROTECTED_ROOTS: [&str; 17] = [
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/boot", "/proc", "/sys", "/dev", "/var", "/snap", "/opt",
    "/root", "/srv", "/run",
];
/// Bounds the paths remembered from scans for quarantine.
const MAX_FLAGGED: usize = 10_000;
/// Files and language field of one browser upload.
const MAX_UPLOAD_FILES: usize = 2000;
const MAX_LANG_BYTES: usize = 16;
/// Prefix of the folder each browser upload is written to, inside [`SANDBOX_DIR`].
const UPLOAD_SANDBOX_PREFIX: &str = "upload_scan_";
/// A flagged upload stays this long for the quarantine button, then its sandbox is deleted.
pub const UPLOAD_SANDBOX_KEEP: Duration = Duration::from_secs(3600);
/// Longest client file name shown in the scan report.
const MAX_SHOWN_NAME: usize = 255;

/// Files a directory scan of this process reported as threats: the only paths outside the
/// upload sandbox a quarantine may move (the signatures are broad, so a match alone would
/// let almost any file be moved).
static FLAGGED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

fn remember_flagged(threats: &[Value]) {
    let mut flagged = FLAGGED.lock().unwrap_or_else(|e| e.into_inner());
    if flagged.len() >= MAX_FLAGGED {
        flagged.clear();
    }
    flagged.extend(threats.iter().filter_map(|t| t["file"].as_str()).map(resolve));
}

/// `Path(p).resolve()`: absolute, symlinks resolved as far as the path exists.
pub(crate) fn resolve(path: &str) -> PathBuf {
    let p = Path::new(path);
    std::fs::canonicalize(p).unwrap_or_else(|_| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()))
}

/// `Path(name).suffix`
fn suffix(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => name[i..].to_string(),
        _ => String::new(),
    }
}

/// `os.walk` (top-down, readdir order, symlinked folders listed but not entered): calls
/// `visit(dir, file names)` until it returns false.
fn walk(root: &Path, visit: &mut dyn FnMut(&Path, &[String]) -> bool) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let (mut dirs, mut files) = (Vec::new(), Vec::new());
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if path.is_dir() {
                if !entry.file_type().is_ok_and(|t| t.is_symlink()) {
                    dirs.push(path);
                }
            } else {
                files.push(name);
            }
        }
        if !visit(&dir, &files) {
            return;
        }
        stack.extend(dirs.into_iter().rev());
    }
}

pub async fn directory_extensions(Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &[required("path")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let mut root = resolve(&text(&query, "path"));
    if !root.is_dir() {
        root = resolve(".");
    }
    let scanned = root.clone();
    let (count, mut extensions) = tokio::task::spawn_blocking(move || {
        let mut found = std::collections::BTreeSet::new();
        let mut count = 0usize;
        walk(&scanned, &mut |_, files| {
            for file in files {
                count += 1;
                let ext = suffix(file).to_lowercase();
                if !ext.is_empty() {
                    found.insert(ext);
                }
                if count >= MAX_EXTENSION_SAMPLE {
                    return false;
                }
            }
            true
        });
        (count, found.into_iter().collect::<Vec<_>>())
    })
    .await
    .unwrap_or_default();
    if extensions.is_empty() {
        extensions = DEFAULT_EXTENSIONS.iter().map(|e| e.to_string()).collect();
    }
    Json(json!({ "status": "success", "path": root.to_string_lossy(), "total_files_sampled": count, "extensions": extensions })).into_response()
}

/// Python's `repr()` of a list of strings.
fn py_list_repr(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))).collect();
    format!("[{}]", quoted.join(", "))
}

struct Lang {
    de: bool,
    it: bool,
}

/// A local directory scan for the calendar (`malware_scan` items): Italian logs, every extension.
pub fn scan_tree(engine: &Engine, root: &Path) -> Result<(usize, Vec<String>, Vec<Value>), Value> {
    let (mut logs, mut threats) = (Logs::new(), Vec::new());
    let scanned = directory_scan(engine, &root.to_string_lossy(), None, &Lang { de: false, it: true }, &mut logs, &mut threats)?;
    Ok((scanned, logs.into_lines(), threats))
}

/// Signature rules, then the engine's hash list and YARA rules, on one file.
fn scan_one(session: &mut Session<'_>, path: &Path) -> Vec<Value> {
    let mut found = malware_signatures::scan_file(path);
    found.extend(session.scan(path));
    found
}

/// [`scan_one`] with the name rules matched against `name` (an upload's client name).
fn scan_one_named(session: &mut Session<'_>, path: &Path, name: &str) -> Vec<Value> {
    let mut found = malware_signatures::scan_file_named(path, name);
    found.extend(session.scan(path));
    found
}

fn directory_scan(engine: &Engine, raw_path: &str, extensions: Option<Vec<String>>, lang: &Lang, logs: &mut Logs, threats: &mut Vec<Value>) -> Result<usize, Value> {
    let root = resolve(raw_path);
    let shown_root = root.display().to_string();
    let start = if lang.de { "Starte lokalen Verzeichnis-Scan:" } else if lang.it { "Inizio scansione directory locale:" } else { "Starting local directory scan:" };
    logs.push(format!("[OMNIA SEC-AUDIT] {start} {shown_root}"), Msg::new("scan.dir_start").with("path", shown_root.as_str()));
    if !root.exists() {
        return Err(json!({
            "status": "error",
            "message": format!("{} {shown_root}", if lang.de { "Verzeichnis nicht gefunden:" } else { "Directory non trovata:" }),
            "msg": Msg::new("scan.dir_not_found").with("path", shown_root.as_str()),
            "logs": logs.lines(), "logs_msg": logs.msgs(), "threats": [],
        }));
    }
    let allowed: Option<Vec<String>> = extensions.filter(|e| !e.is_empty()).map(|list| {
        let mut unique: Vec<String> = Vec::new();
        for ext in list.into_iter().map(|e| e.to_lowercase()) {
            if !unique.contains(&ext) {
                unique.push(ext);
            }
        }
        unique
    });
    let (filter_msg, filter_param) = match &allowed {
        Some(list) => (py_list_repr(list), Value::from(py_list_repr(list))),
        None => ((if lang.de { "Alle Erweiterungen" } else { "Tutte le estensioni" }).to_string(), Msg::new("scan.all_extensions").to_value()),
    };
    logs.push(
        format!("[OMNIA SEC-AUDIT] {} {filter_msg}", if lang.de { "Angewendeter Dateiendungs-Filter:" } else { "Filtro estensioni applicato:" }),
        Msg::new("scan.filter").with("filter", filter_param),
    );
    let mut scanned = 0usize;
    engine.session(|session| walk(&root, &mut |dir, files| {
        let first_of_dir = threats.len();
        for file in files {
            let path = dir.join(file);
            if allowed.as_ref().is_some_and(|a| !a.contains(&suffix(file).to_lowercase())) {
                continue;
            }
            scanned += 1;
            let found = scan_one(session, &path);
            if let Some(first) = found.first() {
                let label = if lang.de { "KRITISCHER ALARM" } else { "ALLARME CRITICO" };
                let kind = first["threat_type"].as_str().unwrap_or_default();
                logs.push(
                    format!("[{label}] {} {file}: {kind}", if lang.de { "Anomalie erkannt in" } else { "Rilevata anomalia in" }),
                    Msg::new("scan.anomaly").with("file", file.as_str()).with("type", kind),
                );
                threats.extend(found);
            }
            if scanned >= MAX_SCANNED_FILES {
                threats.extend(malware_engine::lua_trio_finding(dir, files, &threats[first_of_dir..]));
                logs.push(
                    format!("[OMNIA SEC-AUDIT] {}", if lang.de { "Maximales Sitzungslimit erreicht (2000 Dateien)." } else { "Raggiunto limite massimo per sessione (2000 file)." }),
                    Msg::new("scan.file_limit"),
                );
                return false;
            }
        }
        threats.extend(malware_engine::lua_trio_finding(dir, files, &threats[first_of_dir..]));
        true
    }));
    remember_flagged(threats);
    let summary = if lang.de {
        format!("Scan abgeschlossen. Geprüfte Dateien: {scanned}. Erkannte Bedrohungen: {}.", threats.len())
    } else {
        format!("Scansione completata. File controllati: {scanned}. Minacce rilevate: {}.", threats.len())
    };
    logs.push(format!("[OMNIA SEC-AUDIT] {summary}"), Msg::new("scan.dir_done").with("files", scanned).with("threats", threats.len()));
    Ok(scanned)
}

async fn endpoint_scan(target: &str, port: i64, de: bool, logs: &mut Logs, threats: &mut Vec<Value>) {
    logs.push(
        format!("[OMNIA SEC-AUDIT] {} IP {target}:{port}...", if de { "Starte Netzwerk-Endpunkt-Scan auf" } else { "Inizio scansione endpoint di rete su" }),
        Msg::new("scan.endpoint_start").with("target", target).with("port", port),
    );
    let connect = async {
        let port = u16::try_from(port).map_err(|_| "connect_ex(): port must be 0-65535.".to_string())?;
        let host = target.to_string();
        let ip = tokio::task::spawn_blocking(move || crate::network_audit::resolve_ipv4(&host)).await.map_err(|e| e.to_string())??;
        Ok::<bool, String>(matches!(tokio::time::timeout(ENDPOINT_TIMEOUT, tokio::net::TcpStream::connect((ip, port))).await, Ok(Ok(_))))
    };
    let open = match connect.await {
        Ok(open) => open,
        Err(e) => {
            logs.push(
                format!("[{}] {target}: {e}", if de { "VERBINDUNGSFEHLER" } else { "ERRORE CONNESSIONE" }),
                Msg::new("scan.endpoint_error").with("target", target).with("error", e),
            );
            false
        }
    };
    if open {
        logs.push(
            if de { format!("[PORT SCAN] Port {port} OFFEN auf {target}.") } else { format!("[PORT SCAN] Porta {port} APERTA su {target}.") },
            Msg::new("scan.endpoint_open").with("target", target).with("port", port),
        );
        if [21, 23, 445, 3389].contains(&port) {
            threats.push(json!({
                "threat_type": "HIGH_RISK_PORT_EXPOSED", "file": format!("{target}:{port}"),
                "detail": if de { "Kritischer unverschlüsselter Port exponiert" } else { "Porta critica non cifrata o ad alto rischio esposta" },
                "detail_msg": Msg::new("scan.endpoint_risky_port"),
                "severity": "HIGH",
            }));
        }
    } else {
        logs.push(
            if de { format!("[PORT SCAN] Port {port} GESCHLOSSEN auf {target}.") } else { format!("[PORT SCAN] Porta {port} CHIUSA o filtrata su {target}.") },
            Msg::new("scan.endpoint_closed").with("target", target).with("port", port),
        );
    }
    logs.push(format!("[OMNIA SEC-AUDIT] {}", if de { "Endpunktprüfung abgeschlossen." } else { "Verifica endpoint completata." }), Msg::new("scan.endpoint_done"));
}

fn string_items(p: &Value, field: &str) -> Result<Option<Vec<String>>, Response> {
    let Some(list) = p[field].as_array() else { return Ok(None) };
    let mut items = Vec::new();
    for (i, item) in list.iter().enumerate() {
        match item.as_str() {
            Some(s) => items.push(s.to_string()),
            None => {
                let error = json!([{ "type": "string_type", "loc": ["body", field, i], "msg": "Input should be a valid string", "input": item }]);
                return Err((StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response());
            }
        }
    }
    Ok(Some(items))
}

pub async fn scan_directory(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let fields = [
        required("target_type"), optional("target_path"), optional("target_url"),
        Field::list("selected_extensions").or("null").nullable(), optional("ip_address"),
        Field::int("ip_port").or("null").nullable(), required("lang").or("\"de\"").nullable(),
    ];
    let p = match parse_body(&body, &fields) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let extensions = match string_items(&p, "selected_extensions") {
        Ok(e) => e,
        Err(response) => return response,
    };
    let target_type = text(&p, "target_type").to_lowercase();
    let lang = Lang { de: is_de(&p["lang"]), it: p["lang"].as_str().unwrap_or("").to_lowercase().starts_with("it") };
    let (mut logs, mut threats, mut scanned) = (Logs::new(), Vec::new(), 0usize);
    let mut url_report = Value::Null;
    let or_text = |name: &str| p[name].as_str().filter(|s| !s.is_empty()).map(str::to_string);

    match target_type.as_str() {
        "directory" => {
            let raw = or_text("target_path").unwrap_or_else(|| ".".into());
            let engine = malware_engine::engine(&ctx);
            let result = tokio::task::spawn_blocking(move || {
                let outcome = directory_scan(&engine, &raw, extensions, &lang, &mut logs, &mut threats);
                (outcome, logs, threats)
            })
            .await;
            let Ok((outcome, l, t)) = result else { return crate::py_compat::internal_server_error() };
            match outcome {
                Ok(n) => (scanned, logs, threats) = (n, l, t),
                Err(error) => return Json(error).into_response(),
            }
        }
        "url" => {
            let target = or_text("target_url").or_else(|| or_text("target_path")).unwrap_or_default();
            let report = url_audit(target.trim(), lang.de, true, malware_engine::engine(&ctx)).await;
            logs.extend_from(&report);
            threats.extend(report["threats"].as_array().cloned().unwrap_or_default());
            scanned = report["scanned_count"].as_u64().unwrap_or(1) as usize;
            url_report = report;
        }
        "ip" => {
            let target = or_text("ip_address").unwrap_or_else(|| "127.0.0.1".into());
            let port = p["ip_port"].as_i64().filter(|p| *p != 0).unwrap_or(22);
            endpoint_scan(&target, port, lang.de, &mut logs, &mut threats).await;
        }
        // the SSH scan with a password typed in the form is gone (session 19l): Linux servers are
        // read by the SSH inventory (Endpoint, stored credentials, pinned host key) and scanned by
        // the endpoint agent with the signed rules
        "server" => {
            return refusal(StatusCode::GONE, "scan_server_target_removed", "The server target of Omnia Scan was removed: use Endpoint > Linux servers via SSH, or the Omnia agent on the server.".into());
        }
        _ => {}
    }
    let mut answer = json!({ "status": "success", "target_type": target_type, "scanned_count": scanned, "threats_count": threats.len(), "threats": &threats, "logs": logs.lines(), "logs_msg": logs.msgs() });
    // findings of the file and URL scans become threats (list, realtime alert, e-mail)
    let source = match target_type.as_str() {
        _ if threats.is_empty() => None,
        "directory" => Some(scan_alerts::local_source(&ctx).await),
        "url" => Some(scan_alerts::url_source(&url_report)),
        _ => None,
    };
    if ["directory", "url"].contains(&target_type.as_str()) {
        answer["threat_alerts"] = match source {
            Some(source) => scan_alerts::record(&ctx, &source, &threats).await,
            None => scan_alerts::nothing_recorded(),
        };
    }
    Json(answer).into_response()
}

/// The first `limit` bytes of a text field; the rest is read and dropped, never buffered.
pub(crate) async fn read_capped(field: &mut axum::extract::multipart::Field<'_>, limit: usize) -> String {
    let mut kept = Vec::new();
    while let Ok(Some(chunk)) = field.chunk().await {
        let room = limit.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Deletes the upload sandboxes in `root` older than `keep` (all of them with `Duration::ZERO`,
/// at startup): the samples a scan received never stay on disk in clear (security test
/// 2026-11-17, B24). Returns how many were deleted.
pub fn remove_upload_sandboxes(root: &Path, keep: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else { return 0 };
    let now = std::time::SystemTime::now();
    let old = |e: &std::fs::DirEntry| {
        keep.is_zero() || e.metadata().and_then(|m| m.modified()).is_ok_and(|t| now.duration_since(t).unwrap_or_default() >= keep)
    };
    let mut removed = 0;
    for entry in entries.filter_map(Result::ok) {
        let is_sandbox = entry.file_name().to_str().is_some_and(|n| n.starts_with(UPLOAD_SANDBOX_PREFIX)) && entry.file_type().is_ok_and(|t| t.is_dir());
        if is_sandbox && old(&entry) {
            match std::fs::remove_dir_all(entry.path()) {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!("Upload scan sandbox {} not removed: {e}", entry.path().display()),
            }
        }
    }
    removed
}

/// After the scan only the flagged files stay (for the quarantine button); a sandbox with none
/// is deleted at once.
fn keep_only_flagged(sandbox: &Path, stored: &[(String, PathBuf)], flagged: &[PathBuf]) {
    for (_, dest) in stored.iter().filter(|(_, dest)| !flagged.contains(dest)) {
        let _ = std::fs::remove_file(dest);
    }
    if flagged.is_empty() {
        let _ = std::fs::remove_dir_all(sandbox);
    }
}

/// The client's file name as shown in the report: no control or direction characters, shortened.
/// It is only text: the file on disk has a name chosen by the server.
fn shown_name(raw: &str) -> String {
    let clean = crate::ot_assets::clean_text(raw, MAX_SHOWN_NAME);
    if clean.is_empty() { "uploaded_file".into() } else { clean }
}

/// The name the content rules match: the last part of the client's name, as Python's sandbox
/// file was called.
fn matched_name(raw: &str) -> &str {
    raw.rsplit(['/', '\\']).next().unwrap_or(raw)
}

/// The sandbox file of the `index`-th upload: chosen by the server, never from the client's
/// name (security test 2026-11-17, M8: a `\` in the name left the folder on a Windows server).
fn sandbox_file_name(index: usize) -> String {
    format!("file_{index:04}.upload")
}

fn upload_too_large() -> Response {
    let message = format!("Upload larger than the {} MB scan limit.", MAX_UPLOAD_BYTES / (1024 * 1024));
    (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({ "detail": message, "code": "upload_too_large" }))).into_response()
}

/// The browser upload is written to a fresh sandbox first (the language field may come
/// after the files), then scanned in the order received.
pub async fn scan_uploaded_files(State(ctx): State<AppContext>, multipart: Result<Multipart, axum::extract::multipart::MultipartRejection>) -> Response {
    // a form that is not multipart has no `files` field, as FastAPI reports it
    let Ok(mut multipart) = multipart else {
        let error = json!([{ "type": "missing", "loc": ["body", "files"], "msg": "Field required", "input": null }]);
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response();
    };
    remove_upload_sandboxes(Path::new(SANDBOX_DIR), UPLOAD_SANDBOX_KEEP);
    let sandbox_id = format!("{UPLOAD_SANDBOX_PREFIX}{}_{}", chrono::Local::now().format("%Y%m%d_%H%M%S"), hex::encode(rand::random::<[u8; 4]>()));
    let sandbox = Path::new(SANDBOX_DIR).join(&sandbox_id);
    if std::fs::create_dir_all(&sandbox).is_err() {
        return crate::py_compat::internal_server_error();
    }
    let (mut stored, mut lang, mut total, mut saw_files) = (Vec::<(String, PathBuf)>::new(), "it".to_string(), 0u64, false);
    let (mut failure, mut skipped): (Option<String>, usize) = (None, 0);
    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            // a broken or cut body is an error, not the end of the upload
            Err(e) => {
                let _ = std::fs::remove_dir_all(&sandbox);
                return detail(crate::http_limits::multipart_error_status(&e), e.to_string());
            }
        };
        match field.name() {
            Some("lang") => lang = read_capped(&mut field, MAX_LANG_BYTES).await,
            Some("files") => {
                saw_files = true;
                if stored.len() >= MAX_UPLOAD_FILES {
                    skipped += 1;
                    continue;
                }
                let raw = shown_name(field.file_name().unwrap_or_default());
                let dest = sandbox.join(sandbox_file_name(stored.len()));
                let mut file = match std::fs::File::create(&dest) {
                    Ok(f) => f,
                    Err(e) => {
                        failure.get_or_insert(e.to_string());
                        continue;
                    }
                };
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            total += chunk.len() as u64;
                            if total > MAX_UPLOAD_BYTES {
                                drop(file);
                                let _ = std::fs::remove_dir_all(&sandbox);
                                return upload_too_large();
                            }
                            if let Err(e) = file.write_all(&chunk) {
                                failure.get_or_insert(e.to_string());
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = std::fs::remove_dir_all(&sandbox);
                            return detail(crate::http_limits::multipart_error_status(&e), e.to_string());
                        }
                    }
                }
                stored.push((raw, dest));
            }
            _ => {}
        }
    }
    if !saw_files {
        let _ = std::fs::remove_dir_all(&sandbox);
        let error = json!([{ "type": "missing", "loc": ["body", "files"], "msg": "Field required", "input": null }]);
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response();
    }
    let de = lang.to_lowercase().starts_with("de");
    let count = stored.len();
    let engine = malware_engine::engine(&ctx);
    let report = tokio::task::spawn_blocking(move || engine.session(|session| {
        let mut logs = Logs::new();
        logs.push(
            format!("[OMNIA SEC-AUDIT] {} {count} {}.", if de { "Dateien erfolgreich vom Browser empfangen:" } else { "Ricevuti file via upload dal browser:" }, if de { "Dateien" } else { "file" }),
            Msg::new("scan.upload_received").with("count", count),
        );
        logs.push(
            format!("[OMNIA SEC-AUDIT] {} {sandbox_id}", if de { "Erstelle sichere temporäre Sandbox:" } else { "Creazione sandbox di analisi protetta:" }),
            Msg::new("scan.upload_sandbox").with("sandbox", sandbox_id.as_str()),
        );
        logs.push(
            format!("[OMNIA SEC-AUDIT] {}", if de { "Starte Tiefenprüfung auf Ransomware, Würmer und Metasploit-Payloads..." } else { "Avvio analisi euristica approfondita su ransomware, worm e payload C2..." }),
            Msg::new("scan.upload_deep"),
        );
        let mut threats: Vec<Value> = Vec::new();
        let mut flagged: Vec<PathBuf> = Vec::new();
        for (raw, dest) in &stored {
            let mut found = scan_one_named(session, dest, matched_name(raw));
            if let Some(first) = found.first() {
                let (kind, detail) = (first["threat_type"].as_str().unwrap_or_default(), first["detail"].as_str().unwrap_or_default());
                logs.push(
                    format!(
                        "[{}] {} {raw}: {kind} ({detail})",
                        if de { "KRITISCHER ALARM" } else { "ALLARME CRITICO" },
                        if de { "Bedrohung erkannt in" } else { "Minaccia rilevata in" },
                    ),
                    Msg::new("scan.upload_threat").with("file", raw.as_str()).with("type", kind).with("detail", detail),
                );
                for item in &mut found {
                    item["file"] = json!(raw);
                    item["sandbox_path"] = json!(dest.to_string_lossy());
                }
                threats.extend(found);
                flagged.push(dest.clone());
            } else {
                logs.push(format!("[OK] {raw} - {}", if de { "Sauber / Keine Signatur" } else { "Pulito / Nessuna anomalia" }), Msg::new("scan.upload_clean").with("file", raw.as_str()));
            }
        }
        keep_only_flagged(&sandbox, &stored, &flagged);
        if skipped > 0 {
            logs.push(
                format!("[OMNIA SEC-AUDIT] {} {skipped} (max {MAX_UPLOAD_FILES})", if de { "Nicht geprüfte Dateien, Grenze erreicht:" } else { "File non analizzati, limite raggiunto:" }),
                Msg::new("scan.upload_skipped").with("count", skipped).with("max", MAX_UPLOAD_FILES),
            );
        }
        if let Some(e) = failure {
            logs.push(format!("[ERRORE SCANSIONE UPLOAD] {e}"), Msg::new("scan.upload_error").with("error", e));
        } else {
            let summary = if de {
                format!("Upload-Scan abgeschlossen. Geprüfte Dateien: {count}. Erkannte Bedrohungen: {}.", threats.len())
            } else {
                format!("Scansione upload completata. File analizzati: {count}. Minacce critiche rilevate: {}.", threats.len())
            };
            logs.push(format!("[OMNIA SEC-AUDIT] {summary}"), Msg::new("scan.upload_done").with("files", count).with("threats", threats.len()));
        }
        let mut answer = json!({
            "status": "success", "target_type": "upload", "scanned_count": count, "threats_count": threats.len(), "threats": threats,
            "logs": logs.lines(), "logs_msg": logs.msgs(),
        });
        if skipped > 0 {
            answer["skipped_count"] = json!(skipped);
        }
        answer
    }))
    .await
    .unwrap_or_else(|_| json!({ "status": "error" }));
    Json(report).into_response()
}

/// Files a quarantine must never move: system folders, hidden files and folders of the
/// home (credentials, settings, shell profiles), the database and everything of Omnia
/// except the scan sandbox.
pub(crate) fn protected(ctx: &AppContext, path: &Path) -> bool {
    let inside = |root: &Path| path.starts_with(root);
    if PROTECTED_ROOTS.iter().any(|r| inside(Path::new(r))) {
        return true;
    }
    if let Some(home) = std::env::var_os("HOME").map(|h| resolve(&h.to_string_lossy())) {
        let hidden = path.strip_prefix(&home).ok().and_then(|rest| rest.components().next()).is_some_and(|first| first.as_os_str().to_string_lossy().starts_with('.'));
        if hidden {
            return true;
        }
    }
    let db_dir = ctx.settings.db_path.parent().map(resolve_path).unwrap_or_default();
    if !db_dir.as_os_str().is_empty() && inside(&db_dir) && !inside(&resolve(SANDBOX_DIR)) {
        return true;
    }
    let project = resolve_path(&ctx.settings.project_root);
    inside(&project) && !inside(&resolve(SANDBOX_DIR))
}

fn resolve_path(p: &Path) -> PathBuf {
    resolve(&p.to_string_lossy())
}

fn refusal(status: StatusCode, code: &str, message: String) -> Response {
    (status, Json(json!({ "detail": message, "code": code }))).into_response()
}

/// The quarantine folder, in the project root (its files are listed by `file_quarantine`).
pub(crate) fn quarantine_dir(ctx: &AppContext) -> PathBuf {
    ctx.settings.project_root.join(QUARANTINE_DIR)
}

/// Size, SHA-256 and permission bits of a file about to be quarantined (read once, never run).
fn fingerprint(path: &Path) -> std::io::Result<(u64, String, Option<u32>)> {
    use sha2::{Digest, Sha256};
    let meta = std::fs::metadata(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut hasher)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode())
    };
    #[cfg(not(unix))]
    let mode = None;
    Ok((meta.len(), hex::encode(hasher.finalize()), mode))
}

/// The rules that matched, for the register ("YARA_RULE, OTHER_RULE").
fn detection_of(found: &[Value]) -> String {
    let mut names: Vec<&str> = found.iter().filter_map(|f| f["rule"].as_str().or_else(|| f["threat_type"].as_str())).collect();
    names.dedup();
    names.join(", ")
}

/// A quarantined file can no longer be read, written or run: mode 0000 on Unix; on Windows
/// read-only with an ACL limited to the owner (service account), SYSTEM and Administrators.
pub(crate) fn lock_quarantined(dest: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o000));
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::metadata(dest) {
            let mut permissions = meta.permissions();
            permissions.set_readonly(true);
            let _ = std::fs::set_permissions(dest, permissions);
        }
        if let Err(e) = crate::key_protect::restrict_file(dest) {
            tracing::warn!("quarantine: {e}");
        }
    }
}

/// Moves `from` to `to`, copying across file systems like `shutil.move`.
fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    match std::fs::rename(from, to) {
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            std::fs::copy(from, to)?;
            std::fs::remove_file(from)
        }
        other => other,
    }
}

pub async fn quarantine_file(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &[required("file_path"), optional("sandbox_path"), required("reason").or("\"Rilevata minaccia di sicurezza\"").nullable()]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let candidate = [p["sandbox_path"].as_str(), p["file_path"].as_str()]
        .into_iter()
        .flatten()
        .filter(|c| !c.is_empty())
        .map(resolve)
        .find(|c| c.is_file());
    let Some(path) = candidate else {
        return detail(StatusCode::NOT_FOUND, format!("File non trovato: {}", text(&p, "file_path")));
    };
    if protected(&ctx, &path) {
        return refusal(StatusCode::FORBIDDEN, "quarantine_protected_path", format!("Protected file, quarantine refused: {}", path.display()));
    }
    let uploaded = path.starts_with(resolve(SANDBOX_DIR));
    let reported = uploaded || FLAGGED.lock().unwrap_or_else(|e| e.into_inner()).contains(&path);
    if !reported {
        return refusal(StatusCode::BAD_REQUEST, "quarantine_not_a_threat", format!("{} was not reported by a scan, quarantine refused.", path.display()));
    }
    // an uploaded file is stored under a server name: the name rules match the client's name, as in the scan
    let client_name = uploaded.then(|| matched_name(&text(&p, "file_path")).to_string());
    let (scanned, engine) = (path.clone(), malware_engine::engine(&ctx));
    let found = tokio::task::spawn_blocking(move || {
        engine.session(|session| match &client_name {
            Some(name) => scan_one_named(session, &scanned, name),
            None => scan_one(session, &scanned),
        })
    })
    .await
    .unwrap_or_default();
    if found.is_empty() {
        return refusal(StatusCode::BAD_REQUEST, "quarantine_not_a_threat", format!("No threat signature in {}, quarantine refused.", path.display()));
    }
    let hashed = path.clone();
    let Ok(Ok((size, sha256, mode))) = tokio::task::spawn_blocking(move || fingerprint(&hashed)).await else {
        return detail(StatusCode::INTERNAL_SERVER_ERROR, "Errore durante l'isolamento del file: file non leggibile");
    };
    let dir = quarantine_dir(&ctx);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Errore durante l'isolamento del file: {e}"));
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let mut dest = dir.join(format!("{name}_{stamp}.quarantined"));
    // two files of the same name in one second must not overwrite each other
    for n in 1.. {
        if !dest.exists() {
            break;
        }
        dest = dir.join(format!("{name}_{stamp}_{n}.quarantined"));
    }
    if let Err(e) = move_file(&path, &dest) {
        tracing::error!("Errore durante la quarantena di {}: {e}", path.display());
        return detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Errore durante l'isolamento del file: {e}"));
    }
    lock_quarantined(&dest);
    let detection = detection_of(&found);
    crate::file_quarantine::record(&ctx, crate::file_quarantine::Moved { original: &path, stored: &dest, size, sha256: &sha256, detection: &detection, mode }).await;
    Json(json!({
        "status": "success",
        "message": format!("File '{name}' isolato con successo nella cartella di quarantena protetta."),
        "original_path": path.to_string_lossy(),
        "quarantine_path": dest.to_string_lossy(),
        "quarantined_at": crate::py_compat::isoformat(chrono::Local::now().naive_local()),
    }))
    .into_response()
}

/// `(lang or "de").lower().startswith("de")`
fn is_de(lang: &Value) -> bool {
    lang.as_str().filter(|l| !l.is_empty()).unwrap_or("de").to_lowercase().starts_with("de")
}

pub async fn scan_url(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let fields = [required("url"), required("lang").or("\"de\"").nullable(), Field::int("download_sample").kind(Kind::Bool).or("true").nullable()];
    let p = match parse_body(&body, &fields) {
        Ok(p) => p,
        Err(response) => return response,
    };
    // `download_sample=None` is falsy in Python
    let download = p["download_sample"].as_bool().unwrap_or(false);
    let mut report = url_audit(&text(&p, "url"), is_de(&p["lang"]), download, malware_engine::engine(&ctx)).await;
    // the scanner view audits URLs here: its findings become threats as on `scan_directory`
    if report["status"] == "success" {
        let findings = report["threats"].as_array().cloned().unwrap_or_default();
        report["threat_alerts"] = scan_alerts::record(&ctx, &scan_alerts::url_source(&report), &findings).await;
    }
    Json(report).into_response()
}

pub async fn local_audit_post(body: Bytes) -> Response {
    match parse_body(&body, &[required("target"), required("lang").or("\"de\"").nullable()]) {
        Ok(p) => Json(local_audit(&text(&p, "target"), is_de(&p["lang"])).await).into_response(),
        Err(response) => response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffixes_like_pathlib() {
        assert_eq!(suffix("a.tar.gz"), ".gz");
        assert_eq!(suffix(".bashrc"), "");
        assert_eq!(suffix("a."), "");
        assert_eq!(suffix("README"), "");
    }

    #[test]
    fn upload_names_are_display_text_only() {
        // the stored name never comes from the client (`..\\..\\x`, `C:\\x`, `\\\\server\\share`, `/abs`)
        for index in [0, 7, MAX_UPLOAD_FILES - 1] {
            let stored = sandbox_file_name(index);
            assert!(crate::system_routes::is_safe_file_name(&stored), "{stored}");
        }
        assert_eq!(matched_name("..\\..\\tool.ps1"), "tool.ps1");
        assert_eq!(matched_name("folder/clean.txt"), "clean.txt");
        assert_eq!(shown_name("città\u{202e}gpj.exe\r\n"), "cittàgpj.exe");
        assert_eq!(shown_name(""), "uploaded_file");
        assert_eq!(shown_name(&"a".repeat(1000)).len(), MAX_SHOWN_NAME);
    }

    #[test]
    fn upload_sandboxes_do_not_stay_on_disk() {
        let root = std::env::temp_dir().join(format!("omnia_upload_sandbox_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (clean_only, flagged_one) = (root.join("upload_scan_a"), root.join("upload_scan_b"));
        for dir in [&clean_only, &flagged_one, &root.join("payload_samples")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let files = |dir: &Path| -> Vec<(String, PathBuf)> {
            (0..2).map(|i| {
                let path = dir.join(sandbox_file_name(i));
                std::fs::write(&path, b"x").unwrap();
                (format!("f{i}"), path)
            }).collect()
        };
        let stored = files(&clean_only);
        keep_only_flagged(&clean_only, &stored, &[]);
        assert!(!clean_only.exists(), "a sandbox without threats is deleted");
        let stored = files(&flagged_one);
        keep_only_flagged(&flagged_one, &stored, &[stored[1].1.clone()]);
        assert!(!stored[0].1.exists() && stored[1].1.exists(), "only the flagged file waits for the quarantine");

        assert_eq!(remove_upload_sandboxes(&root, UPLOAD_SANDBOX_KEEP), 0, "a fresh sandbox stays for the quarantine button");
        assert_eq!(remove_upload_sandboxes(&root, Duration::ZERO), 1);
        assert!(!flagged_one.exists() && root.join("payload_samples").exists(), "only upload sandboxes are removed");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn walks_top_down() {
        let dir = std::env::temp_dir().join(format!("omnia_walk_test_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), "").unwrap();
        std::fs::write(dir.join("sub/b.txt"), "").unwrap();
        let mut seen = Vec::new();
        walk(&dir, &mut |d, files| {
            seen.extend(files.iter().map(|f| d.join(f)));
            true
        });
        assert_eq!(seen, [dir.join("a.txt"), dir.join("sub/b.txt")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

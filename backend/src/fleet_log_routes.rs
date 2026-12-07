// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Disconnection log file routes, ported from src/routers/it_assets.py.
//! The page shows the end of the log (`PREVIEW_BYTES`); the download is the whole file. The
//! network monitor moves a log of `MAX_LOG_BYTES` to `<name>.1` and starts a new one
//! (`network_monitor/transitions.rs`), so the file never grows without end.

use crate::py_compat::internal_server_error;
use crate::validation::{parse_params, Field, Kind};
use axum::extract::Query;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;

pub(crate) const LOG_FILE: &str = "verbindungsabbrueche.log";
/// A log this large is rotated before the next line (one older file is kept).
pub(crate) const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// The page shows at most the last this many bytes of the log, from a line start.
pub(crate) const PREVIEW_BYTES: u64 = 64 * 1024;
const LEGACY_LOG_FILE: &str = "disconnessioni_muletti.log";

/// `os.getcwd()/logs`, where Python keeps its log files.
pub(crate) fn log_dir() -> PathBuf {
    std::env::current_dir().unwrap_or_default().join("logs")
}

/// Where a full log is moved before a new one starts.
pub(crate) fn rotated_path(dir: &std::path::Path) -> PathBuf {
    dir.join(format!("{LOG_FILE}.1"))
}

/// The log's header in one of the five interface languages (`it` when the code is unknown).
pub(crate) fn header(lang: &str, created: &str) -> String {
    let (title, created_label, format) = match lang {
        "de" => ("VERBINDUNGSABBRÜCHE LOG", "Erstellt am", "Format: [ZEITSTEMPEL] VERBINDUNGSABBRUCH GERÄT: Gerät='...' | IP=... | MAC=... | Bereich/AP='...' | Online-Dauer vor Fehler: ... | Gesamte Verbindungsabbrüche: N Mal"),
        "en" => ("DISCONNECTION LOG", "Created on", "Format: [TIMESTAMP] DEVICE DISCONNECTED: Device='...' | IP=... | MAC=... | Area/AP='...' | Online time before the failure: ... | Total disconnections: N times"),
        "fr" => ("JOURNAL DES DÉCONNEXIONS", "Créé le", "Format : [HORODATAGE] APPAREIL DÉCONNECTÉ: Appareil='...' | IP=... | MAC=... | Zone/AP='...' | Durée en ligne avant la panne: ... | Déconnexions au total: N fois"),
        "es" => ("REGISTRO DE DESCONEXIONES", "Creado el", "Formato: [MARCA DE TIEMPO] DISPOSITIVO DESCONECTADO: Dispositivo='...' | IP=... | MAC=... | Área/AP='...' | Tiempo en línea antes del fallo: ... | Desconexiones totales: N veces"),
        _ => ("REGISTRO DISCONNESSIONI", "Creato il", "Formato: [DATA E ORA] DISPOSITIVO DISCONNESSO: Dispositivo='...' | IP=... | MAC=... | Area/AP='...' | Tempo online prima dell'errore: ... | Disconnessioni totali: N volte"),
    };
    format!("# === OMNIA FLEET MONITOR - {title} ===\n# {created_label}: {created}\n# {format}\n#\n")
}

/// The caller's interface language (`?lang=`), `it` when missing or unknown.
fn caller_language(params: &HashMap<String, String>) -> &'static str {
    let wanted = params.get("lang").map(|l| l.trim().to_lowercase()).unwrap_or_default();
    crate::user_language::LANGUAGES.iter().find(|l| **l == wanted).copied().unwrap_or(crate::user_language::DEFAULT_LANGUAGE)
}

/// The current log, or the legacy one, created with a header in the caller's language when neither exists.
fn log_path(lang: &str) -> std::io::Result<PathBuf> {
    let dir = log_dir();
    let path = dir.join(LOG_FILE);
    if path.exists() {
        return Ok(path);
    }
    let legacy = dir.join(LEGACY_LOG_FILE);
    if legacy.exists() {
        return Ok(legacy);
    }
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&path, header(lang, &chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()))?;
    Ok(path)
}

pub async fn log_file(Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &[Field::int("download").kind(Kind::Bool).or("false")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let lang = caller_language(&params);
    let Ok(Ok(path)) = tokio::task::spawn_blocking(move || log_path(lang)).await else { return internal_server_error() };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(LOG_FILE).to_string();
    if query["download"] == true {
        return crate::backup_routes::file_response(&path, &name, "text/plain; charset=utf-8").await;
    }
    let Ok(Ok(preview)) = tokio::task::spawn_blocking({
        let path = path.clone();
        move || read_preview(&path, PREVIEW_BYTES)
    })
    .await
    else {
        return internal_server_error();
    };
    let Some(content) = preview.content else { return internal_server_error() };
    let mut answer = json!({
        "status": "success",
        "file_name": name,
        "file_path": path.to_string_lossy(),
        "size_bytes": preview.size,
        "content": content,
    });
    if preview.truncated {
        // only the end is shown: the page says so and offers the download
        answer["truncated"] = json!(true);
    }
    Json(answer).into_response()
}

struct Preview {
    size: u64,
    truncated: bool,
    /// `None`: a whole file that is not UTF-8 (Python read it as strict UTF-8 and failed)
    content: Option<String>,
}

/// The whole file when it is at most `limit` bytes; otherwise its last `limit` bytes from the first
/// line start inside them (a cut multi-byte character is replaced, never a read of the whole file).
fn read_preview(path: &std::path::Path, limit: u64) -> std::io::Result<Preview> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    if size <= limit {
        let mut bytes = Vec::with_capacity(size as usize);
        file.read_to_end(&mut bytes)?;
        return Ok(Preview { size, truncated: false, content: String::from_utf8(bytes).ok() });
    }
    file.seek(SeekFrom::Start(size - limit))?;
    let mut bytes = Vec::with_capacity(limit as usize);
    file.take(limit).read_to_end(&mut bytes)?;
    let start = bytes.iter().position(|b| *b == b'\n').map_or(0, |i| i + 1);
    Ok(Preview { size, truncated: true, content: Some(String::from_utf8_lossy(&bytes[start..]).into_owned()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_follows_the_caller_language() {
        let params = |lang: &str| HashMap::from([("lang".to_string(), lang.to_string())]);
        assert_eq!(caller_language(&params("EN")), "en");
        assert_eq!(caller_language(&params("xx")), "it");
        assert_eq!(caller_language(&HashMap::new()), "it");
        for (lang, title) in [("it", "REGISTRO DISCONNESSIONI"), ("de", "VERBINDUNGSABBRÜCHE LOG"), ("en", "DISCONNECTION LOG"),
                              ("fr", "JOURNAL DES DÉCONNEXIONS"), ("es", "REGISTRO DE DESCONEXIONES")] {
            let text = header(lang, "2026-01-02 03:04:05");
            assert!(text.starts_with(&format!("# === OMNIA FLEET MONITOR - {title} ===\n")), "{text}");
            assert!(text.contains("2026-01-02 03:04:05") && text.ends_with("\n#\n"), "{text}");
            assert!(text.lines().all(|line| line.starts_with('#')), "{text}");
        }
        assert!(!header("it", "t").contains("Gerät"));
    }

    #[test]
    fn the_preview_is_the_end_of_a_long_log_from_a_line_start() {
        let dir = std::env::temp_dir().join(format!("omnia-log-preview-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(LOG_FILE);
        std::fs::write(&path, "# header\n[1] first\n").unwrap();
        let small = read_preview(&path, 64).unwrap();
        assert_eq!((small.size, small.truncated, small.content.as_deref()), (19, false, Some("# header\n[1] first\n")));
        let lines: String = (0..100).map(|i| format!("[{i:03}] Gerät='x'\n")).collect();
        std::fs::write(&path, &lines).unwrap();
        let tail = read_preview(&path, 50).unwrap();
        let text = tail.content.unwrap();
        assert!(tail.truncated && tail.size == lines.len() as u64);
        assert!(text.ends_with("[099] Gerät='x'\n") && text.starts_with('[') && text.len() <= 50, "{text}");
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(read_preview(&path, 64).unwrap().content.is_none(), "a short file that is not UTF-8 stays an error");
        assert_eq!(rotated_path(&dir), dir.join("verbindungsabbrueche.log.1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia deep file analysis.
//!
//! Reads the bytes of a file and reports suspicious content: PDF (JavaScript, automatic
//! actions, launch, embedded files, links to raw IPs), Office OLE2/CFB and OOXML (VBA macros and
//! auto-exec names, external templates and objects, DDE), images (data after the end marker,
//! scripts in metadata, image+archive/program/script polyglots), Lua (source and bytecode, and the
//! interpreter + obfuscated script trio of a folder) and scripts (PowerShell, VBScript/JScript,
//! batch, Python, Node.js).
//!
//! The file is never opened by another program nor run: everything is pure-Rust parsing of a
//! byte slice under hard [`Limits`] (input size, total decompressed bytes, ratio, nesting depth,
//! objects, time). Malformed input stops the parser of that part; it never panics.

mod budget;
mod cfb;
mod image;
mod kind;
mod lua;
mod ooxml;
mod pdf;
mod script;
mod text;
mod vba;
mod zip;

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod sample_tests;

pub use budget::Stop;
pub use kind::{Kind, Severity};

use budget::Ctx;
use std::time::Duration;

/// Hard limits of one [`inspect`] call.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Larger inputs are not inspected at all.
    pub max_file_bytes: usize,
    /// Bytes produced by all decompressions and stream copies of one file.
    pub max_total_decompressed: u64,
    /// Output/input ratio above which one stream is a decompression bomb (past a 1 MiB floor).
    pub max_ratio: u64,
    /// Nesting of containers (OOXML -> vbaProject.bin, PDF -> embedded file, ...).
    pub max_depth: u32,
    /// PDF streams, zip entries, CFB directory entries, image chunks... of one file.
    pub max_objects: usize,
    pub time_budget: Duration,
}

impl Limits {
    pub fn standard() -> Self {
        Self {
            max_file_bytes: 8 * 1024 * 1024,
            max_total_decompressed: 32 * 1024 * 1024,
            max_ratio: 100,
            max_depth: 3,
            max_objects: 10_000,
            time_budget: Duration::from_secs(2),
        }
    }

    /// The low-memory profile (`OMNIA_PROFILE=lite`): a quarter of the decompression budget.
    pub fn lite() -> Self {
        Self { max_total_decompressed: 8 * 1024 * 1024, max_objects: 5_000, ..Self::standard() }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::standard()
    }
}

/// One thing found in a file.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub kind: Kind,
    /// A short excerpt of what was matched (printable ASCII, at most 120 characters). It comes
    /// from the file: attacker data, to be escaped before HTML and never used for decisions.
    pub evidence: Option<String>,
}

impl Finding {
    pub fn id(&self) -> &'static str {
        self.kind.id()
    }

    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

/// The result of [`inspect`].
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// At most one finding per kind, in order of discovery.
    pub findings: Vec<Finding>,
    /// Set when a limit stopped the analysis before the end: the findings may be incomplete.
    pub stopped: Option<Stop>,
    /// Bytes produced by decompression and stream copies (at most `max_total_decompressed`).
    pub decompressed: u64,
}

/// Inspects the content `bytes` of a file called `name` (only its extension is used).
pub fn inspect(name: &str, bytes: &[u8], limits: &Limits) -> Report {
    if bytes.len() > limits.max_file_bytes {
        return Report { findings: Vec::new(), stopped: Some(Stop::FileSize), decompressed: 0 };
    }
    let mut ctx = Ctx::new(limits);
    detect(&mut ctx, name, bytes);
    ctx.into_report()
}

/// File name extension, lowercase, without the dot (`""` when none).
fn extension(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.len() <= 8 => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

const IMAGE_OR_DOC_EXTENSIONS: [&str; 14] =
    ["jpg", "jpeg", "png", "gif", "bmp", "pdf", "doc", "docx", "xls", "xlsx", "txt", "ppt", "pptx", "rtf"];

/// The detector chosen by the content (magic bytes) and, for text, by the extension.
fn detect(ctx: &mut Ctx, name: &str, bytes: &[u8]) {
    if !ctx.alive() {
        return;
    }
    let ext = extension(name);
    if text::is_pe(bytes) && IMAGE_OR_DOC_EXTENSIONS.contains(&ext.as_str()) {
        ctx.add(Kind::DisguisedExtension, Some(format!(".{ext}")));
    }
    let head = &bytes[..bytes.len().min(1024)];
    if text::find(head, b"%PDF-", 0).is_some() {
        pdf::inspect(ctx, bytes);
    } else if bytes.starts_with(&cfb::MAGIC) {
        cfb::inspect_office(ctx, bytes);
    } else if bytes.starts_with(b"PK\x03\x04") {
        ooxml::inspect(ctx, bytes);
    } else if image::is_image(bytes) {
        image::inspect(ctx, bytes);
    } else if lua::is_bytecode(bytes) {
        lua::bytecode(ctx, bytes);
    } else if text::is_text(bytes) {
        script::inspect(ctx, &ext, bytes);
    }
}

/// The interpreter + obfuscated script trio of Lua malware in one folder: `file_names` are the
/// names of the files of the folder, `flagged_lua` the Lua files there that already have a Lua
/// finding (encoded load, obfuscation, bytecode). Returns the finding when the folder holds
/// `luajit.exe` or `lua51.dll` (or `lua5.1.dll`) and at least one flagged Lua file.
pub fn lua_trio(file_names: &[&str], flagged_lua: &[&str]) -> Option<Finding> {
    lua::trio(file_names, flagged_lua)
}

/// Whether a finding of `kind` makes a Lua file count for [`lua_trio`].
pub fn counts_for_lua_trio(kind: Kind) -> bool {
    matches!(kind, Kind::LuaLoadEncoded | Kind::LuaObfuscated | Kind::LuaBytecode | Kind::LuaJitBytecode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_snake_case() {
        let mut ids: Vec<&str> = Kind::ALL.iter().map(|k| k.id()).collect();
        assert!(ids.iter().all(|id| id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')));
        ids.sort();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len());
    }

    #[test]
    fn extensions() {
        assert_eq!(extension("C:\\x\\a.PS1"), "ps1");
        assert_eq!(extension("/a/b.tar.gz"), "gz");
        assert_eq!(extension(".bashrc"), "");
        assert_eq!(extension("noext"), "");
    }

    #[test]
    fn too_large_inputs_are_not_read() {
        let limits = Limits { max_file_bytes: 10, ..Limits::standard() };
        let report = inspect("a.ps1", &[b'a'; 11], &limits);
        assert_eq!(report.stopped, Some(Stop::FileSize));
        assert!(report.findings.is_empty());
    }

    #[test]
    fn disguised_program() {
        let mut pe = vec![0u8; 256];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let report = inspect("holiday.jpg", &pe, &Limits::standard());
        assert_eq!(report.findings[0].kind, Kind::DisguisedExtension);
        assert!(inspect("setup.exe", &pe, &Limits::standard()).findings.is_empty());
    }
}

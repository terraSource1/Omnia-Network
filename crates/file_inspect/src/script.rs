// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Script files: PowerShell, VBScript/JScript, batch, Python, Node.js and Lua source. The
//! language is chosen by the extension or the `#!` line; PowerShell and ransomware checks run
//! on every script (and on VBA macro source), since any of them can launch PowerShell.

use crate::budget::Ctx;
use crate::text::{self, contains, contains_any, has_word};
use crate::{lua, Kind};

/// Shortest base64 argument of `-EncodedCommand` that counts.
const ENCODED_ARG: usize = 40;
/// Shortest base64 / hex blob that counts as encoded code in Python and JavaScript.
const BLOB: usize = 200;

#[derive(Clone, Copy, PartialEq)]
enum Lang {
    PowerShell,
    Wsh,
    Batch,
    Python,
    Node,
    Lua,
}

fn language(ext: &str, lower: &[u8]) -> Option<Lang> {
    let lang = match ext {
        "ps1" | "psm1" | "psd1" => Lang::PowerShell,
        "vbs" | "vbe" | "jse" | "wsf" | "wsh" | "hta" => Lang::Wsh,
        "js" => {
            if contains(lower, b"require(") || contains(lower, b"process.") {
                Lang::Node
            } else {
                Lang::Wsh
            }
        }
        "mjs" | "cjs" => Lang::Node,
        "bat" | "cmd" => Lang::Batch,
        "py" | "pyw" => Lang::Python,
        "lua" => Lang::Lua,
        _ => {
            let first = lower.split(|b| *b == b'\n').next().unwrap_or_default();
            if !first.starts_with(b"#!") {
                return None;
            }
            if contains(first, b"python") {
                Lang::Python
            } else if contains(first, b"node") {
                Lang::Node
            } else if contains(first, b"lua") {
                Lang::Lua
            } else if contains(first, b"pwsh") || contains(first, b"powershell") {
                Lang::PowerShell
            } else {
                return None;
            }
        }
    };
    Some(lang)
}

/// `-e`, `-ec`, `-enc`, ... `-encodedcommand` (also `/enc`) followed by a long base64 argument.
fn encoded_command(lower: &[u8]) -> bool {
    let mut from = 0;
    while let Some(i) = lower[from..].iter().position(|b| *b == b'-' || *b == b'/').map(|p| p + from) {
        from = i + 1;
        if i > 0 && !lower[i - 1].is_ascii_whitespace() {
            continue;
        }
        let flag: Vec<u8> = lower[i + 1..].iter().take(20).take_while(|b| b.is_ascii_alphabetic()).copied().collect();
        let is_flag = !flag.is_empty() && (b"encodedcommand".starts_with(&flag) || flag == b"ec");
        if is_flag && text::base64_after(lower, i + 1 + flag.len()) >= ENCODED_ARG {
            return true;
        }
    }
    false
}

const PS_DOWNLOAD: [&[u8]; 8] = [
    b"downloadstring", b"downloadfile", b"downloaddata", b"invoke-webrequest", b"invoke-restmethod", b"net.webclient", b"start-bitstransfer",
    b"iwr ",
];
const PS_RUN: [&[u8]; 5] = [b"invoke-expression", b"start-process", b"iex(", b"iex (", b"| iex"];
const AMSI: [&[u8]; 4] = [b"amsiutils", b"amsiinitfailed", b"amsiscanbuffer", b"amsicontext"];
const SHADOW: [&[u8]; 6] = [
    b"vssadmin delete shadows", b"vssadmin.exe delete shadows", b"shadowcopy delete", b"win32_shadowcopy", b"recoveryenabled no",
    b"wbadmin delete catalog",
];

/// Checks that apply to every script: PowerShell abuse and shadow-copy deletion.
pub fn common_checks(ctx: &mut Ctx, lower: &[u8]) {
    let powershell = contains(lower, b"powershell") || contains(lower, b"pwsh");
    if encoded_command(lower) && (powershell || ctx.has(Kind::PsHiddenWindow) || contains(lower, b"-nop")) {
        ctx.add(Kind::PsEncodedCommand, None);
    }
    let download = contains_any(lower, &PS_DOWNLOAD);
    let run = contains_any(lower, &PS_RUN).or_else(|| has_word(lower, b"iex").then_some(b"iex".as_slice()));
    if let (Some(d), Some(r)) = (download, run) {
        ctx.add(Kind::PsDownloadExecute, Some(format!("{} + {}", text::clean(d), text::clean(r))));
    }
    if let Some(hit) = contains_any(lower, &AMSI) {
        ctx.add(Kind::PsAmsiBypass, Some(text::clean(hit)));
    }
    let hidden = contains(lower, b"-w hidden") || contains(lower, b"-windowstyle hidden") || contains(lower, b"-win hidden");
    if hidden && (contains(lower, b"-nop") || contains(lower, b"-noprofile")) {
        ctx.add(Kind::PsHiddenWindow, None);
    }
    if let Some(hit) = contains_any(lower, &SHADOW) {
        ctx.add(Kind::ShadowCopyDelete, Some(text::clean(hit)));
    }
}

fn wsh(ctx: &mut Ctx, ext: &str, raw: &[u8], lower: &[u8]) {
    if (ext == "vbe" || ext == "jse" || ext == "wsf" || ext == "hta") && contains(raw, b"#@~^") {
        ctx.add(Kind::WshEncoded, None);
    }
    let shell = contains_any(lower, &[b"wscript.shell", b"shell.application", b"activexobject", b"wscript.createobject"]);
    if let Some(hit) = shell {
        ctx.add(Kind::WshShell, Some(text::clean(hit)));
    }
    let download = contains_any(lower, &[b"msxml2.xmlhttp", b"msxml2.serverxmlhttp", b"winhttp.winhttprequest", b"microsoft.xmlhttp", b"adodb.stream"]);
    let run = contains_any(lower, &[b".run", b".exec", b"shellexecute"]);
    if shell.is_some() && download.is_some() && run.is_some() {
        ctx.add(Kind::WshDownloadExecute, download.map(text::clean));
    }
}

fn batch(ctx: &mut Ctx, lower: &[u8]) {
    let certutil = contains(lower, b"certutil") && (contains(lower, b"-urlcache") || contains(lower, b"/urlcache") || contains(lower, b"-decode"));
    if certutil {
        ctx.add(Kind::BatchDownload, Some("certutil".into()));
    } else if contains(lower, b"bitsadmin") && contains(lower, b"/transfer") {
        ctx.add(Kind::BatchDownload, Some("bitsadmin".into()));
    }
    if contains(lower, b"reg add") && contains(lower, b"\\currentversion\\run") {
        ctx.add(Kind::BatchRunKey, None);
    }
}

fn python(ctx: &mut Ctx, lower: &[u8]) {
    let runs = has_word(lower, b"exec(") || has_word(lower, b"eval(");
    let decodes = contains_any(lower, &[b"b64decode(", b"zlib.decompress(", b"marshal.loads(", b"codecs.decode(", b"bytes.fromhex("]);
    if runs && decodes.is_some() {
        ctx.add(Kind::PyExecEncoded, decodes.map(text::clean));
    }
    let download = contains_any(lower, &[b"urllib.request", b"urlretrieve(", b"requests.get(", b"urlopen("]);
    let start = contains_any(lower, &[b"subprocess.", b"os.system(", b"os.startfile(", b"os.popen("]);
    if let (Some(d), Some(s)) = (download, start) {
        ctx.add(Kind::PyDownloadExecute, Some(format!("{} + {}", text::clean(d), text::clean(s))));
    }
}

fn javascript(ctx: &mut Ctx, lang: Lang, lower: &[u8]) {
    let evals = has_word(lower, b"eval(") || contains(lower, b"new function(") || has_word(lower, b"function(atob");
    let blob = text::longest_base64(lower) >= BLOB || text::longest_run(lower, |b| b.is_ascii_hexdigit()) >= BLOB;
    if evals && (blob || contains(lower, b"atob(") || contains(lower, b"fromcharcode")) {
        ctx.add(Kind::JsEvalEncoded, None);
    }
    if lang == Lang::Node && contains(lower, b"child_process") {
        let download = contains_any(lower, &[b"http.get(", b"https.get(", b"fetch(", b"axios", b"request("]);
        if let Some(d) = download {
            ctx.add(Kind::JsChildProcessDownload, Some(text::clean(d)));
        }
    }
}

/// A text file named with extension `ext`.
pub fn inspect(ctx: &mut Ctx, ext: &str, raw: &[u8]) {
    let lower = text::lower(raw);
    let Some(lang) = language(ext, &lower) else { return };
    common_checks(ctx, &lower);
    match lang {
        Lang::PowerShell => {}
        Lang::Wsh => {
            wsh(ctx, ext, raw, &lower);
            javascript(ctx, lang, &lower);
        }
        Lang::Batch => batch(ctx, &lower),
        Lang::Python => python(ctx, &lower),
        Lang::Node => javascript(ctx, lang, &lower),
        Lang::Lua => {
            let raw = &raw[..raw.len().min(text::TEXT_CAP)];
            lua::source(ctx, raw, &lower);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_flags() {
        let b64 = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA";
        for flag in ["-e", "-ec", "-enc", "-EncodedCommand", "/enc"] {
            let line = format!("powershell.exe -nop {flag} {b64}").to_ascii_lowercase();
            assert!(encoded_command(line.as_bytes()), "{flag}");
        }
        assert!(!encoded_command(b"powershell -file run.ps1 -verbose"));
        assert!(!encoded_command(b"powershell -enc short"));
    }
}

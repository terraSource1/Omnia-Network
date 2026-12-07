// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Content types of static files, chosen as Python's `mimetypes.guess_type` chooses them
//! (Starlette's `FileResponse` calls it): CPython's built-in table, overridden by the
//! system's `mime.types` files read in the same order, so on one machine both backends
//! give every extension the same type.

use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

/// `mimetypes.knownfiles`, read in this order; later entries override earlier ones.
const KNOWN_FILES: [&str; 9] = [
    "/etc/mime.types",
    "/etc/httpd/mime.types",
    "/etc/httpd/conf/mime.types",
    "/etc/apache/mime.types",
    "/etc/apache2/mime.types",
    "/usr/local/etc/httpd/conf/mime.types",
    "/usr/local/lib/netscape/mime.types",
    "/usr/local/etc/httpd/conf/mime.types",
    "/usr/local/etc/mime.types",
];
/// `mimetypes.suffix_map`
const SUFFIX_MAP: [(&str, &str); 6] =
    [(".svgz", ".svg.gz"), (".tgz", ".tar.gz"), (".taz", ".tar.gz"), (".tz", ".tar.gz"), (".tbz2", ".tar.bz2"), (".txz", ".tar.xz")];
/// `mimetypes.encodings_map` (only the keys matter here)
const ENCODINGS: [&str; 5] = [".gz", ".Z", ".bz2", ".xz", ".br"];

/// Python's built-in strict table (`mimetypes._types_map_default`, CPython 3.12), extension -> type.
const BUILTIN: &[(&str, &str)] = &[
    (".3g2", "audio/3gpp2"),
    (".3gp", "audio/3gpp"),
    (".3gpp", "audio/3gpp"),
    (".3gpp2", "audio/3gpp2"),
    (".a", "application/octet-stream"),
    (".aac", "audio/aac"),
    (".adts", "audio/aac"),
    (".ai", "application/postscript"),
    (".aif", "audio/x-aiff"),
    (".aifc", "audio/x-aiff"),
    (".aiff", "audio/x-aiff"),
    (".ass", "audio/aac"),
    (".au", "audio/basic"),
    (".avi", "video/x-msvideo"),
    (".avif", "image/avif"),
    (".bat", "text/plain"),
    (".bcpio", "application/x-bcpio"),
    (".bin", "application/octet-stream"),
    (".bmp", "image/bmp"),
    (".c", "text/plain"),
    (".cdf", "application/x-netcdf"),
    (".cpio", "application/x-cpio"),
    (".csh", "application/x-csh"),
    (".css", "text/css"),
    (".csv", "text/csv"),
    (".dll", "application/octet-stream"),
    (".doc", "application/msword"),
    (".dot", "application/msword"),
    (".dvi", "application/x-dvi"),
    (".eml", "message/rfc822"),
    (".eps", "application/postscript"),
    (".etx", "text/x-setext"),
    (".exe", "application/octet-stream"),
    (".gif", "image/gif"),
    (".gtar", "application/x-gtar"),
    (".h", "text/plain"),
    (".h5", "application/x-hdf5"),
    (".hdf", "application/x-hdf"),
    (".heic", "image/heic"),
    (".heif", "image/heif"),
    (".htm", "text/html"),
    (".html", "text/html"),
    (".ico", "image/vnd.microsoft.icon"),
    (".ief", "image/ief"),
    (".jpe", "image/jpeg"),
    (".jpeg", "image/jpeg"),
    (".jpg", "image/jpeg"),
    (".js", "text/javascript"),
    (".json", "application/json"),
    (".ksh", "text/plain"),
    (".latex", "application/x-latex"),
    (".loas", "audio/aac"),
    (".m1v", "video/mpeg"),
    (".m3u", "application/vnd.apple.mpegurl"),
    (".m3u8", "application/vnd.apple.mpegurl"),
    (".man", "application/x-troff-man"),
    (".me", "application/x-troff-me"),
    (".mht", "message/rfc822"),
    (".mhtml", "message/rfc822"),
    (".mif", "application/x-mif"),
    (".mjs", "text/javascript"),
    (".mov", "video/quicktime"),
    (".movie", "video/x-sgi-movie"),
    (".mp2", "audio/mpeg"),
    (".mp3", "audio/mpeg"),
    (".mp4", "video/mp4"),
    (".mpa", "video/mpeg"),
    (".mpe", "video/mpeg"),
    (".mpeg", "video/mpeg"),
    (".mpg", "video/mpeg"),
    (".ms", "application/x-troff-ms"),
    (".n3", "text/n3"),
    (".nc", "application/x-netcdf"),
    (".nq", "application/n-quads"),
    (".nt", "application/n-triples"),
    (".nws", "message/rfc822"),
    (".o", "application/octet-stream"),
    (".obj", "application/octet-stream"),
    (".oda", "application/oda"),
    (".opus", "audio/opus"),
    (".p12", "application/x-pkcs12"),
    (".p7c", "application/pkcs7-mime"),
    (".pbm", "image/x-portable-bitmap"),
    (".pdf", "application/pdf"),
    (".pfx", "application/x-pkcs12"),
    (".pgm", "image/x-portable-graymap"),
    (".pl", "text/plain"),
    (".png", "image/png"),
    (".pnm", "image/x-portable-anymap"),
    (".pot", "application/vnd.ms-powerpoint"),
    (".ppa", "application/vnd.ms-powerpoint"),
    (".ppm", "image/x-portable-pixmap"),
    (".pps", "application/vnd.ms-powerpoint"),
    (".ppt", "application/vnd.ms-powerpoint"),
    (".ps", "application/postscript"),
    (".pwz", "application/vnd.ms-powerpoint"),
    (".py", "text/x-python"),
    (".pyc", "application/x-python-code"),
    (".pyo", "application/x-python-code"),
    (".qt", "video/quicktime"),
    (".ra", "audio/x-pn-realaudio"),
    (".ram", "application/x-pn-realaudio"),
    (".ras", "image/x-cmu-raster"),
    (".rdf", "application/xml"),
    (".rgb", "image/x-rgb"),
    (".roff", "application/x-troff"),
    (".rtx", "text/richtext"),
    (".sgm", "text/x-sgml"),
    (".sgml", "text/x-sgml"),
    (".sh", "application/x-sh"),
    (".shar", "application/x-shar"),
    (".snd", "audio/basic"),
    (".so", "application/octet-stream"),
    (".src", "application/x-wais-source"),
    (".srt", "text/plain"),
    (".sv4cpio", "application/x-sv4cpio"),
    (".sv4crc", "application/x-sv4crc"),
    (".svg", "image/svg+xml"),
    (".swf", "application/x-shockwave-flash"),
    (".t", "application/x-troff"),
    (".tar", "application/x-tar"),
    (".tcl", "application/x-tcl"),
    (".tex", "application/x-tex"),
    (".texi", "application/x-texinfo"),
    (".texinfo", "application/x-texinfo"),
    (".tif", "image/tiff"),
    (".tiff", "image/tiff"),
    (".tr", "application/x-troff"),
    (".trig", "application/trig"),
    (".tsv", "text/tab-separated-values"),
    (".txt", "text/plain"),
    (".ustar", "application/x-ustar"),
    (".vcf", "text/x-vcard"),
    (".vtt", "text/vtt"),
    (".wasm", "application/wasm"),
    (".wav", "audio/x-wav"),
    (".webm", "video/webm"),
    (".webmanifest", "application/manifest+json"),
    (".wiz", "application/msword"),
    (".wsdl", "application/xml"),
    (".xbm", "image/x-xbitmap"),
    (".xlb", "application/vnd.ms-excel"),
    (".xls", "application/vnd.ms-excel"),
    (".xml", "text/xml"),
    (".xpdl", "application/xml"),
    (".xpm", "image/x-xpixmap"),
    (".xsl", "application/xml"),
    (".xwd", "image/x-xwindowdump"),
    (".zip", "application/zip"),
];

/// `MimeTypes.readfp`: "type ext1 ext2 ...", with `#` starting a comment word.
fn read_mime_types(text: &str, table: &mut HashMap<String, String>) {
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().take_while(|w| !w.starts_with('#')).collect();
        if let Some((kind, suffixes)) = words.split_first() {
            for suffix in suffixes {
                table.insert(format!(".{suffix}"), (*kind).to_string());
            }
        }
    }
}

static TYPES: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    let mut table: HashMap<String, String> = BUILTIN.iter().map(|(ext, kind)| (ext.to_string(), kind.to_string())).collect();
    for file in KNOWN_FILES {
        if let Ok(text) = std::fs::read_to_string(file) {
            read_mime_types(&text, &mut table);
        }
    }
    table
});

/// `posixpath.splitext`: leading dots of the file name do not start an extension.
fn splitext(path: &str) -> (&str, &str) {
    let sep = path.rfind('/').map_or(0, |i| i + 1);
    if let Some(dot) = path.rfind('.') {
        if dot >= sep && path[sep..dot].bytes().any(|b| b != b'.') {
            return (&path[..dot], &path[dot..]);
        }
    }
    (path, "")
}

/// `mimetypes.guess_type(path)[0]` (strict).
pub fn guess(path: &str) -> Option<&'static str> {
    guess_in(&TYPES, path)
}

fn guess_in<'a>(types: &'a HashMap<String, String>, path: &str) -> Option<&'a str> {
    let (base, ext) = splitext(path);
    let (mut base, mut ext) = (base.to_string(), ext.to_string());
    while let Some((_, replacement)) = SUFFIX_MAP.iter().find(|(suffix, _)| *suffix == ext.to_lowercase()) {
        let joined = format!("{base}{replacement}");
        let (b, e) = splitext(&joined);
        (base, ext) = (b.to_string(), e.to_string());
    }
    // encodings are case sensitive, the type lookup is not (CPython 3.12 lowercases the extension)
    if ENCODINGS.contains(&ext.as_str()) {
        ext = splitext(&base).1.to_string();
    }
    types.get(&ext.to_lowercase()).map(String::as_str)
}

/// The `content-type` Starlette's `FileResponse` sends for `path`.
pub fn content_type(path: &Path) -> String {
    let kind = guess(&path.to_string_lossy()).unwrap_or("application/octet-stream");
    if kind.starts_with("text/") && !kind.to_lowercase().contains("charset=") {
        format!("{kind}; charset=utf-8")
    } else {
        kind.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin() -> HashMap<String, String> {
        BUILTIN.iter().map(|(ext, kind)| (ext.to_string(), kind.to_string())).collect()
    }

    // Expected values from mimetypes.MimeTypes().guess_type (built-in table only) in CPython 3.12
    #[test]
    fn guesses_like_python() {
        let table = builtin();
        let cases = [
            ("/srv/web/app.js", Some("text/javascript")),
            ("/srv/web/STYLE.CSS", Some("text/css")),
            ("/srv/web/report.pdf", Some("application/pdf")),
            ("/srv/web/app.js.gz", Some("text/javascript")),
            ("/srv/web/archive.tgz", Some("application/x-tar")),
            ("/srv/web/logo.svgz", Some("image/svg+xml")),
            ("/srv/web/data.gz", None),
            ("/srv/web/.htaccess", None),
            ("/srv/web/no_extension", None),
            ("/srv/web/LOGO.SVGZ", Some("image/svg+xml")),
            ("/srv/web/app.js.GZ", None),
            ("/srv/we.b/no_extension", None),
        ];
        for (path, expected) in cases {
            assert_eq!(guess_in(&table, path), expected, "{path}");
        }
    }

    #[test]
    fn splitext_matches_posixpath() {
        assert_eq!(splitext("/a/b.tar.gz"), ("/a/b.tar", ".gz"));
        assert_eq!(splitext("/a/.bashrc"), ("/a/.bashrc", ""));
        assert_eq!(splitext("/a/..x"), ("/a/..x", ""));
        assert_eq!(splitext("/a/x."), ("/a/x", "."));
        assert_eq!(splitext("/a.b/c"), ("/a.b/c", ""));
    }

    #[test]
    fn system_files_override_the_builtin_table() {
        let mut table = HashMap::from([(".js".to_string(), "text/javascript".to_string())]);
        read_mime_types("# comment\napplication/javascript js mjs # trailing\n\nimage/x-test tst\n", &mut table);
        assert_eq!(table[".js"], "application/javascript");
        assert_eq!(table[".mjs"], "application/javascript");
        assert_eq!(table[".tst"], "image/x-test");
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn text_types_get_utf8_charset() {
        assert_eq!(content_type(Path::new("/x/index.html")), "text/html; charset=utf-8");
        assert_eq!(content_type(Path::new("/x/blob")), "application/octet-stream");
    }
}

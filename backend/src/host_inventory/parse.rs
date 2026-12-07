// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Parsers of what a server prints (part C) and the shared types every part uses. Owned by the
//! integrator for the types: **do not change their shape without telling the integrator**; part C
//! fills the function bodies. Pure functions: no I/O, no panics on hostile input (very long lines,
//! control characters, missing fields are skipped and counted in `skipped`). The agent route of
//! part B receives these same types as JSON.

use serde::{Deserialize, Serialize};

/// Longest text kept in any field (names, versions, addresses, origins, process names).
pub const MAX_FIELD_CHARS: usize = 256;

/// `/etc/os-release`: `ID`, `VERSION_ID`, `NAME`/`PRETTY_NAME`; empty strings when missing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRelease {
    pub id: String,
    pub version_id: String,
    pub name: String,
}

/// One installed package. `kind`: `dpkg`, `rpm` or `apk` (the names `vuln::identify::software` uses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub kind: String,
}

/// One listening socket. `proto`: `tcp`, `tcp6`, `udp`, `udp6`. `process`/`pid` are `None` when
/// the account could not see them (another user's socket without root): never invented.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// One established connection, same rules as `ListeningPort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// A package the server's own package manager says has a security update waiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityUpdate {
    pub package: String,
    pub installed: String,
    pub available: String,
    pub origin: String,
}

/// What a parser returns: at most `cap` items, whether more were cut, and how many lines were
/// skipped as unreadable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub truncated: bool,
    pub skipped: usize,
}

impl<T> Default for Listing<T> {
    fn default() -> Self {
        Listing { items: Vec::new(), truncated: false, skipped: 0 }
    }
}

/// Untrusted text made safe to store: control characters dropped, trimmed, at most `max_chars`.
pub fn clean(text: &str, max_chars: usize) -> String {
    text.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max_chars).collect()
}

/// Longest line read; a longer line is hostile or broken and is skipped.
pub const MAX_LINE_CHARS: usize = 4096;
/// `origin` of an Alpine update: `apk version -l '<'` lists every newer package and Alpine marks
/// no security pocket, so these are "updates available", not proven security updates.
pub const ALPINE_ANY_UPDATE: &str = "alpine-any-update";
/// rpm architectures a dnf/yum package name may end with.
const RPM_ARCHES: &[&str] = &["x86_64", "noarch", "aarch64", "i686", "i386", "ppc64le", "s390x", "armv7hl", "src"];

/// What one line of a listing is.
enum Line<T> {
    Item(T),
    /// A line the format has but that holds no item (headers, notes, removed packages).
    Ignore,
    /// An unreadable line: counted in `skipped`.
    Bad,
}

/// The non-empty lines of `text` (`\r` trimmed); a line too long or holding a control character
/// other than a tab is `None`.
fn lines(text: &str) -> impl Iterator<Item = Option<&str>> {
    text.lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .map(|l| (l.len() <= MAX_LINE_CHARS && !l.chars().any(|c| c.is_control() && c != '\t')).then_some(l))
}

fn collect<T>(text: &str, cap: usize, parse: impl Fn(&str) -> Line<T>) -> Listing<T> {
    let mut out = Listing::default();
    for line in lines(text) {
        match line.map_or(Line::Bad, &parse) {
            Line::Item(_) if out.items.len() >= cap => {
                out.truncated = true;
                break;
            }
            Line::Item(item) => out.items.push(item),
            Line::Ignore => {}
            Line::Bad => out.skipped += 1,
        }
    }
    out
}

/// A name, version or address token: printable ASCII, no spaces, not too long.
fn token_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD_CHARS && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The first whitespace-separated token of `s` and what follows it.
fn next_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((&s[..end], &s[end..]))
}

/// A shell-style value of os-release: surrounding quotes removed, `\"`, `\\`, `\$`, `` \` `` unescaped.
fn unquote(value: &str) -> String {
    let v = value.trim();
    let inner = ['"', '\''].iter().find_map(|q| v.strip_prefix(*q).and_then(|r| r.strip_suffix(*q))).unwrap_or(v);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `cat /etc/os-release`.
pub fn os_release(text: &str) -> OsRelease {
    let (mut out, mut name, mut pretty) = (OsRelease::default(), String::new(), String::new());
    for line in lines(text).flatten() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let value = clean(&unquote(value), MAX_FIELD_CHARS);
        match key.trim() {
            "ID" => out.id = value.to_ascii_lowercase().chars().take(64).collect(),
            "VERSION_ID" => out.version_id = value.chars().take(64).collect(),
            "NAME" => name = value,
            "PRETTY_NAME" => pretty = value,
            _ => {}
        }
    }
    out.name = if pretty.is_empty() { name } else { pretty };
    out
}

/// `dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n'` (recommended: only
/// installed packages are kept) or the two-column `'${Package}\t${Version}\n'`.
fn dpkg_line(line: &str) -> Line<(String, String)> {
    let fields: Vec<&str> = line.split('\t').collect();
    let (status, name, version) = match fields.as_slice() {
        [name, version] => (None, name.trim(), version.trim()),
        [status, name, version] => (Some(status.trim()), name.trim(), version.trim()),
        _ => return Line::Bad,
    };
    // `ii`/`hi`: installed; `rc` (removed, configuration left), `un` (unknown) are not
    if status.is_some_and(|s| s.chars().nth(1) != Some('i')) || (version.is_empty() && token_ok(name)) {
        return Line::Ignore;
    }
    if !token_ok(name) || !token_ok(version) {
        return Line::Bad;
    }
    Line::Item((name.to_string(), version.to_string()))
}

/// `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'`; the zero epoch is dropped.
fn rpm_line(line: &str) -> Line<(String, String)> {
    let Some((name, evr)) = line.split_once('\t') else { return Line::Bad };
    let (name, evr) = (name.trim(), evr.trim());
    if !token_ok(name) || !token_ok(evr) {
        return Line::Bad;
    }
    // the signing keys rpm lists as packages
    if name == "gpg-pubkey" {
        return Line::Ignore;
    }
    let evr = evr.strip_prefix("0:").or_else(|| evr.strip_prefix("(none):")).unwrap_or(evr);
    Line::Item((name.to_string(), evr.to_string()))
}

/// `name-version-rN` of Alpine (`busybox-1.36.1-r29` → `busybox`, `1.36.1-r29`).
fn split_apk(s: &str) -> Option<(&str, String)> {
    let (rest, release) = s.rsplit_once('-')?;
    let digits = release.strip_prefix('r')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (name, version) = rest.rsplit_once('-')?;
    if name.is_empty() || !version.bytes().next()?.is_ascii_digit() {
        return None;
    }
    Some((name, format!("{version}-{release}")))
}

/// `apk info -v`.
fn apk_line(line: &str) -> Line<(String, String)> {
    let line = line.trim();
    match split_apk(line) {
        Some((name, version)) if token_ok(line) => Line::Item((name.to_string(), version)),
        _ => Line::Bad,
    }
}

/// The package listing of `kind` (`dpkg`: `dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n'`
/// (recommended, or the two-column `'${Package}\t${Version}\n'`), `rpm`:
/// `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'`, `apk`: `apk info -v`).
/// An unknown `kind` gives an empty listing.
pub fn packages(text: &str, kind: &str, cap: usize) -> Listing<Package> {
    let parse: fn(&str) -> Line<(String, String)> = match kind {
        "dpkg" => dpkg_line,
        "rpm" => rpm_line,
        "apk" => apk_line,
        _ => return Listing::default(),
    };
    collect(text, cap, |line| match parse(line) {
        Line::Item((name, version)) => Line::Item(Package { name, version, kind: kind.to_string() }),
        Line::Ignore => Line::Ignore,
        Line::Bad => Line::Bad,
    })
}

/// One line of `ss -H`: the netid and state columns are printed only when more than one socket
/// type or state was asked for, so both are optional.
struct SsLine<'a> {
    netid: &'a str,
    state: Option<&'a str>,
    local: &'a str,
    peer: &'a str,
    process: &'a str,
}

fn is_count(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn ss_line(line: &str) -> Option<SsLine<'_>> {
    let (mut token, mut rest) = next_token(line)?;
    let mut netid = "tcp";
    if token == "tcp" || token == "udp" {
        netid = token;
        (token, rest) = next_token(rest)?;
    }
    let mut state = None;
    if !is_count(token) {
        if !token.bytes().all(|b| b.is_ascii_uppercase() || b == b'-') {
            return None;
        }
        state = Some(token);
        (token, rest) = next_token(rest)?;
    }
    let (send_q, rest) = next_token(rest)?;
    if !is_count(token) || !is_count(send_q) {
        return None;
    }
    let (local, rest) = next_token(rest)?;
    let (peer, rest) = next_token(rest)?;
    Some(SsLine { netid, state, local, peer, process: rest.trim() })
}

/// `addr:port` of ss: `0.0.0.0:22`, `[::]:80`, `127.0.0.53%lo:53`, `*:9100`, `[fe80::1%eth0]:8080`.
/// Returns (address, IPv6 socket, port; `None` for `*`). `*` is the wildcard of a dual-stack
/// IPv6 socket.
fn endpoint(s: &str) -> Option<(String, bool, Option<u16>)> {
    let (host, port) = s.rsplit_once(':')?;
    let port = if port == "*" { None } else { Some(port.parse::<u16>().ok()?) };
    let (addr, v6) = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(inner) => (inner, true),
        None => (host, host == "*" || host.contains(':')),
    };
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '%' | '*' | '-' | '_');
    if addr.is_empty() || addr.len() > 64 || !addr.chars().all(allowed) {
        return None;
    }
    Some((addr.to_string(), v6, port))
}

/// The first process of `users:(("sshd",pid=902,fd=3),...)`; `(None, None)` when ss showed none
/// (another user's socket seen without root).
fn ss_process(s: &str) -> (Option<String>, Option<u32>) {
    let Some(start) = s.find("((\"") else { return (None, None) };
    let rest = &s[start + 3..];
    let Some(end) = rest.find("\",") else { return (None, None) };
    let name = clean(&rest[..end], MAX_FIELD_CHARS);
    let entry = rest[end..].split(')').next().unwrap_or("");
    let pid = entry.split(',').find_map(|f| f.strip_prefix("pid=")).and_then(|p| p.parse::<u32>().ok());
    ((!name.is_empty()).then_some(name), pid)
}

fn proto(netid: &str, v6: bool) -> String {
    if v6 { format!("{netid}6") } else { netid.to_string() }
}

/// `ss -H -tulpn`.
pub fn listening(text: &str, cap: usize) -> Listing<ListeningPort> {
    collect(text, cap, |line| {
        let Some(ss) = ss_line(line) else { return Line::Bad };
        let Some((addr, v6, Some(port))) = endpoint(ss.local) else { return Line::Bad };
        let (process, pid) = ss_process(ss.process);
        Line::Item(ListeningPort { proto: proto(ss.netid, v6), addr, port, process, pid })
    })
}

/// `ss -H -tnp state established` (with a state filter `ss` prints no State column; the state is
/// then `ESTAB`, as ss names it).
pub fn established(text: &str, cap: usize) -> Listing<Connection> {
    collect(text, cap, |line| {
        let Some(ss) = ss_line(line) else { return Line::Bad };
        let (Some((local_addr, v6, Some(local_port))), Some((remote_addr, _, Some(remote_port)))) = (endpoint(ss.local), endpoint(ss.peer)) else {
            return Line::Bad;
        };
        let (process, pid) = ss_process(ss.process);
        let state = ss.state.unwrap_or("ESTAB").to_string();
        Line::Item(Connection { proto: proto(ss.netid, v6), local_addr, local_port, remote_addr, remote_port, state, process, pid })
    })
}

/// An apt origin (`Debian-Security:12/stable-security`, `Ubuntu:22.04/jammy-security`) is a
/// security pocket when its label or suite ends with `-security`.
fn is_security_origin(origin: &str) -> bool {
    origin.to_ascii_lowercase().split([':', '/']).any(|part| part.trim().ends_with("-security"))
}

/// `Inst pkg [installed] (available Origin:ver/suite, Origin:ver/suite [arch])`.
fn apt_line(line: &str) -> Line<SecurityUpdate> {
    let Some(rest) = line.strip_prefix("Inst ") else { return Line::Ignore };
    let Some((package, rest)) = next_token(rest) else { return Line::Bad };
    // a package newly installed has no `[installed]`: not an update of something present
    let Some(rest) = rest.trim_start().strip_prefix('[') else { return Line::Ignore };
    let Some((installed, rest)) = rest.split_once(']') else { return Line::Bad };
    let Some((inner, _)) = rest.trim_start().strip_prefix('(').and_then(|r| r.split_once(')')) else { return Line::Bad };
    let Some((available, origins)) = next_token(inner) else { return Line::Bad };
    if !token_ok(package) || !token_ok(installed) || !token_ok(available) {
        return Line::Bad;
    }
    let origins = origins.split('[').next().unwrap_or("");
    let security: Vec<&str> = origins.split(',').map(str::trim).filter(|o| is_security_origin(o)).collect();
    if security.is_empty() {
        return Line::Ignore;
    }
    let origin = clean(&security.join(", "), MAX_FIELD_CHARS);
    Line::Item(SecurityUpdate { package: package.to_string(), installed: installed.to_string(), available: available.to_string(), origin })
}

/// `apt-get -s upgrade`: only `Inst` lines whose origin is a security pocket.
pub fn apt_security_updates(text: &str, cap: usize) -> Listing<SecurityUpdate> {
    collect(text, cap, apt_line)
}

/// `name-[epoch:]version-release.arch` → (name, `[epoch:]version-release`), the zero epoch dropped.
fn split_nevra(s: &str) -> Option<(&str, String)> {
    let (rest, arch) = s.rsplit_once('.')?;
    if !RPM_ARCHES.contains(&arch) {
        return None;
    }
    let (rest, release) = rest.rsplit_once('-')?;
    let (name, version) = rest.rsplit_once('-')?;
    if name.is_empty() || release.is_empty() || !version.bytes().next()?.is_ascii_digit() {
        return None;
    }
    let version = version.strip_prefix("0:").unwrap_or(version);
    Some((name, format!("{version}-{release}")))
}

/// `ALSA-2024:6356 Important/Sec. openssl-1:3.0.7-28.el9_4.x86_64` (dnf 4, yum) or
/// `FEDORA-2024-1 security Moderate pkg-1.0-1.fc41.x86_64 2024-...` (dnf 5).
fn dnf_line(line: &str) -> Line<SecurityUpdate> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let Some(type_at) = tokens.iter().position(|t| t.ends_with("/Sec.") || t.eq_ignore_ascii_case("security")) else { return Line::Ignore };
    let Some((name, available)) = tokens.iter().skip(1).find_map(|t| split_nevra(t)) else { return Line::Bad };
    let advisory = tokens[0];
    if type_at == 0 || !token_ok(advisory) || !token_ok(name) || !token_ok(&available) {
        return Line::Bad;
    }
    let severity = match tokens[type_at].strip_suffix("/Sec.") {
        Some(word) => word,
        None => tokens.get(type_at + 1).filter(|t| t.bytes().all(|b| b.is_ascii_alphabetic())).copied().unwrap_or(""),
    };
    let origin = clean(&format!("{advisory} {severity}"), MAX_FIELD_CHARS);
    Line::Item(SecurityUpdate { package: name.to_string(), installed: String::new(), available, origin })
}

/// `dnf -q updateinfo list --security` / `yum -q updateinfo list security`. The listing names the
/// fixed version only: `installed` is empty until `with_installed` fills it from the packages.
pub fn dnf_security_updates(text: &str, cap: usize) -> Listing<SecurityUpdate> {
    collect(text, cap, dnf_line)
}

/// `busybox-1.36.1-r29   < 1.36.1-r30`.
fn apk_update_line(line: &str) -> Line<SecurityUpdate> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().is_some_and(|t| *t == "Installed:") {
        return Line::Ignore;
    }
    let [installed_full, "<", available] = tokens.as_slice() else { return Line::Bad };
    let Some((name, installed)) = split_apk(installed_full) else { return Line::Bad };
    if !token_ok(installed_full) || !token_ok(available) {
        return Line::Bad;
    }
    Line::Item(SecurityUpdate { package: name.to_string(), installed, available: available.to_string(), origin: ALPINE_ANY_UPDATE.into() })
}

/// `apk version -l '<'`: Alpine marks no security pocket, so every update is listed with the
/// origin `ALPINE_ANY_UPDATE` (shown as "update available", not as a proven security fix).
pub fn apk_updates(text: &str, cap: usize) -> Listing<SecurityUpdate> {
    collect(text, cap, apk_update_line)
}

/// The updates with an empty `installed` given the version the package listing holds (dnf/yum
/// name only the fixed version).
pub fn with_installed(updates: Vec<SecurityUpdate>, packages: &[Package]) -> Vec<SecurityUpdate> {
    let installed: std::collections::HashMap<&str, &str> = packages.iter().map(|p| (p.name.as_str(), p.version.as_str())).collect();
    updates
        .into_iter()
        .map(|u| match installed.get(u.package.as_str()) {
            Some(version) if u.installed.is_empty() => SecurityUpdate { installed: version.to_string(), ..u },
            _ => u,
        })
        .collect()
}

#[cfg(test)]
#[path = "parse_tests.rs"]
mod fixture_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_drops_control_characters_and_caps() {
        assert_eq!(clean("  ngin\u{1b}[31mx\n ", 10), "ngin[31mx");
        assert_eq!(clean(&"a".repeat(500), MAX_FIELD_CHARS).len(), MAX_FIELD_CHARS);
    }
}

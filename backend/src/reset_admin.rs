// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `omnia_backend_rust reset-admin`: administrator credential recovery on the local database,
//! the port of `src/cli/reset_admin.py` (`python -m src.cli.reset_admin`). It works on the
//! database file directly, so it runs with the service stopped or running, like the Python tool.
//!
//! ```text
//! omnia_backend_rust reset-admin [-u USER] [--password-stdin | -p PASSWORD] [-r] [-l] [--db-path FILE]
//! ```

use crate::password_policy::{self, PasswordPolicy};
use crate::{config::Settings, db, passwords, schema, setup_routes};
use rand::seq::SliceRandom;
use sqlx::{Row, SqlitePool};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const SUBCOMMAND: &str = "reset-admin";
const DEFAULT_USERNAME: &str = "admin";
const GENERATED_PASSWORD_LEN: usize = 16;
const PASSWORD_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*+?";
const BANNER: &str = "=================================================================";
const USAGE: &str = "Usage: omnia_backend_rust reset-admin [-u USERNAME] [--password-stdin | -p PASSWORD] [-r] [-l] [--db-path FILE]\n\
  -u, --username USERNAME      administrator to reset or create (default: admin)\n\
      --password-stdin         read the new password from the first line of standard input\n\
  -p, --password PASSWORD      new password; visible in `ps` and the shell history, prefer --password-stdin\n\
                               (neither: prompt, or generated when not interactive)\n\
  -r, --generate-rescue-key    generate and store a fresh emergency rescue key\n\
  -l, --list-users             list the configured users and exit\n\
      --db-path FILE           SQLite database to use instead of DB_PATH";

#[derive(Debug, Default, PartialEq)]
pub struct Args {
    pub username: Option<String>,
    pub password: Option<String>,
    pub password_stdin: bool,
    pub generate_rescue_key: bool,
    pub list_users: bool,
    pub db_path: Option<PathBuf>,
}

/// What the command changed.
#[derive(Debug, PartialEq)]
pub struct Outcome {
    /// "created" or "updated"
    pub action: &'static str,
    pub rescue_key: Option<String>,
}

pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut parsed = Args::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |what: &str| {
            inline.clone().or_else(|| iter.next().cloned()).ok_or_else(|| format!("{name}: expected {what}"))
        };
        match name {
            "-u" | "--username" => parsed.username = Some(value("a username")?),
            "-p" | "--password" => parsed.password = Some(value("a password")?),
            "--db-path" => parsed.db_path = Some(PathBuf::from(value("a file")?)),
            "--password-stdin" => parsed.password_stdin = true,
            "-r" | "--generate-rescue-key" => parsed.generate_rescue_key = true,
            "-l" | "--list-users" => parsed.list_users = true,
            _ => return Err(format!("unrecognized argument: {arg}")),
        }
    }
    if parsed.password_stdin && parsed.password.is_some() {
        return Err("-p and --password-stdin: give the password one way only".into());
    }
    Ok(parsed)
}

fn generate_password(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len).map(|_| *PASSWORD_ALPHABET.choose(&mut rng).expect("alphabet is not empty") as char).collect()
}

/// A generated password the stored rule accepts (long enough for a raised minimum too).
fn generate_strong_password(policy: &PasswordPolicy, username: &str) -> String {
    let len = GENERATED_PASSWORD_LEN.max(policy.min_length as usize);
    loop {
        let password = generate_password(len);
        if password_policy::check_with(policy, &password, username).is_ok() {
            return password;
        }
    }
}

/// Why the rule refuses `password` (None: it passes), as the lines the command prints.
fn weakness(policy: &PasswordPolicy, password: &str, username: &str) -> Option<String> {
    let reasons = password_policy::check_with(policy, password, username).err()?;
    let lines: Vec<String> = reasons
        .iter()
        .map(|reason| match *reason {
            password_policy::TOO_SHORT => format!("    - too_short: use at least {} characters", policy.min_length),
            password_policy::FEW_CLASSES => format!("    - few_classes: mix at least {} of lower case, upper case, digits, symbols", policy.min_classes),
            password_policy::COMMON_PASSWORD => "    - common: it is in the list of common passwords".to_string(),
            password_policy::CONTAINS_USERNAME => "    - contains_username: it contains the username".to_string(),
            password_policy::TOO_LONG => format!("    - too_long: use at most {} characters", password_policy::MAX_LENGTH),
            other => format!("    - {other}"),
        })
        .collect();
    Some(format!("[!] Error: the password is too weak. Nothing was changed.\n{}", lines.join("\n")))
}

/// Resets the password of an existing user (who becomes Administrator) or creates the administrator,
/// marks the system initialised, switches off the account's two-factor authentication (a lost
/// phone is a reason to run this), lifts a lock of the account made by hand (security test
/// 2026-11-17, B15; a running server forgets it within a minute), ends the account's sessions
/// (whoever held one keeps nothing after the reset) and, on request, stores a new rescue key.
pub async fn reset_or_create_admin(
    pool: &SqlitePool,
    username: &str,
    password: &str,
    new_rescue_key: bool,
) -> Result<Outcome, sqlx::Error> {
    let hash = passwords::hash_password(password);
    crate::two_factor::ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    let existing = sqlx::query("SELECT id FROM users WHERE username = ? LIMIT 1").bind(username).fetch_optional(&mut *tx).await?;
    let action = if let Some(row) = existing {
        sqlx::query("UPDATE users SET password = ?, role = 'Administrator' WHERE id = ?")
            .bind(&hash)
            .bind(row.get::<i64, _>(0))
            .execute(&mut *tx)
            .await?;
        "updated"
    } else {
        sqlx::query(
            "INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department, tenant_id) \
             VALUES (?, ?, 'Administrator', 'Global', '', ?, '', 'default')",
        )
        .bind(username)
        .bind(&hash)
        .bind(setup_routes::ADMIN_AREAS)
        .execute(&mut *tx)
        .await?;
        "created"
    };
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('system_initialized', 'true')").execute(&mut *tx).await?;
    sqlx::query("DELETE FROM user_totp WHERE username = ?").bind(username).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM user_totp_recovery WHERE username = ?").bind(username).execute(&mut *tx).await?;
    let rescue_key = new_rescue_key.then(setup_routes::new_rescue_key);
    if let Some(key) = &rescue_key {
        sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
            .bind(passwords::hash_password(key))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    crate::login_defense::unlock_in_database(pool, username).await?;
    crate::sessions::revoke_user(pool, username, "Administrator", true).await?;
    Ok(Outcome { action, rescue_key })
}

async fn list_users(pool: &SqlitePool) -> Result<String, sqlx::Error> {
    let rows = sqlx::query("SELECT id, username, role, assigned_location, scope FROM users ORDER BY id ASC").fetch_all(pool).await?;
    let rule = "-".repeat(75);
    let mut out = format!("\n[+] Registered Users in Omnia Network:\n{:<4} | {:<24} | {:<14} | {:<14} | {:<10}\n{rule}\n", "ID", "Username", "Role", "Location", "Scope");
    if rows.is_empty() {
        out.push_str("    (No users found in database)\n");
    }
    for row in rows {
        let text = |index: usize| row.try_get::<Option<String>, _>(index).ok().flatten().filter(|v| !v.is_empty());
        out.push_str(&format!(
            "{:<4} | {:<24} | {:<14} | {:<14} | {:<10}\n",
            row.get::<i64, _>(0),
            text(1).unwrap_or_default(),
            text(2).unwrap_or_default(),
            text(3).unwrap_or_else(|| "N/A".into()),
            text(4).unwrap_or_else(|| "Global".into()),
        ));
    }
    out.push_str(&rule);
    out.push('\n');
    Ok(out)
}

/// Where a secret goes: a terminal sees it; anything else (a pipe, a log collector, a CI job)
/// gets a `0600` file next to the database and only its path is printed.
fn reveal_secret(secret: &str, to_terminal: bool, dir: &Path, file_name: &str) -> Result<String, String> {
    if to_terminal {
        return Ok(secret.to_string());
    }
    let path = dir.join(file_name);
    write_private_file(&path, secret).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(format!("(not shown: standard output is not a terminal; written to {}, readable by its owner only; read it, then delete the file)", path.display()))
}

/// Writes `content` to a new owner-only file at `path`. An old file (or a link planted there) is
/// removed first, and the new one is created exclusively without following links, so the secret
/// never lands in a file someone else prepared or can read.
fn write_private_file(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    writeln!(file, "{content}")
}

/// What the summary says of the new password: a generated one is shown on a terminal or put in a
/// private file (nobody knows it yet); one the operator typed or piped is not printed back into
/// the terminal or a log (security test 2026-11-17).
fn password_line(password: &str, generated: bool, to_terminal: bool, dir: &Path) -> Result<String, String> {
    if generated {
        reveal_secret(password, to_terminal, dir, "reset-admin-password.txt")
    } else {
        Ok("(the one you gave, not shown)".to_string())
    }
}

/// The first line of standard input without its line ending (spaces are part of a password).
fn read_password_line() -> String {
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.trim_end_matches(['\r', '\n']).to_string()
}

fn read_line() -> String {
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.trim().to_string()
}

fn prompt(text: &str) -> String {
    print!("{text}");
    let _ = std::io::stdout().flush();
    read_line()
}

/// A line typed without echo (`stty`), like Python's `getpass`; echoed if the terminal cannot be switched.
fn prompt_hidden(text: &str) -> String {
    let stty = |flag: &str| Command::new("stty").arg(flag).stdin(Stdio::inherit()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    let hidden = stty("-echo");
    let line = prompt(text);
    if hidden {
        stty("echo");
        println!();
    }
    line
}

/// Runs the command when the first argument is `reset-admin`; the exit code, or None for a normal start.
pub async fn run_if_requested() -> Option<i32> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) != Some(SUBCOMMAND) {
        return None;
    }
    if argv[1..].iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Some(0);
    }
    let args = match parse_args(&argv[1..]) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            return Some(2);
        }
    };
    Some(match run(args).await {
        Ok(code) => code,
        Err(message) => {
            eprintln!("[!] Error: {message}");
            1
        }
    })
}

async fn run(args: Args) -> Result<i32, String> {
    let db_path = args.db_path.clone().unwrap_or_else(|| Settings::load().db_path);
    if let Some(dir) = db_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let pool = db::open(&db_path).await.map_err(|e| format!("cannot open {}: {e}", db_path.display()))?;
    schema::init_db(&pool).await.map_err(|e| format!("cannot prepare the database: {e}"))?;

    println!("{BANNER}\n  OMNIA NETWORK - ENTERPRISE DISASTER RECOVERY & ADMIN TOOL  \n{BANNER}");
    println!("[*] Target Database: {}", db_path.display());
    if args.list_users {
        print!("{}", list_users(&pool).await.map_err(|e| e.to_string())?);
        return Ok(0);
    }

    let interactive = std::io::stdin().is_terminal();
    let username = match args.username.filter(|u| !u.is_empty()) {
        Some(username) => username,
        None if interactive => Some(prompt("[?] Enter Administrator username [admin]: ")).filter(|u| !u.is_empty()).unwrap_or_else(|| DEFAULT_USERNAME.into()),
        None => DEFAULT_USERNAME.into(),
    };
    let policy = password_policy::load(&pool).await;
    if args.password.is_some() {
        eprintln!("[!] Warning: -p leaves the password in `ps` and the shell history; use --password-stdin or the prompt.");
    }
    let from_stdin = if args.password_stdin {
        let line = read_password_line();
        if line.is_empty() {
            println!("[!] Error: --password-stdin read an empty line. Nothing was changed.");
            return Ok(1);
        }
        Some(line)
    } else {
        None
    };
    // (password, generated here): only a generated password is shown, never one the operator gave
    let (password, generated) = match from_stdin.or(args.password.filter(|p| !p.is_empty())) {
        Some(password) => (password, false),
        None if interactive => {
            let first = prompt_hidden("[?] Enter new password (leave blank to auto-generate): ");
            if first.is_empty() {
                (generate_strong_password(&policy, &username), true)
            } else if prompt_hidden("[?] Confirm new password: ") == first {
                (first, false)
            } else {
                println!("[!] Error: Passwords do not match. Aborting.");
                return Ok(1);
            }
        }
        None => (generate_strong_password(&policy, &username), true),
    };
    if let Some(message) = weakness(&policy, &password, &username) {
        println!("{message}");
        return Ok(1);
    }

    // release 0.3.0 migration before the first administrator exists: a brand-new install run through
    // reset-admin before its first start stays passive instead of looking like an upgrade
    crate::good_neighbour::run_at_startup(&pool).await;
    let outcome = reset_or_create_admin(&pool, &username, &password, args.generate_rescue_key).await.map_err(|e| e.to_string())?;
    println!("\n[✓] Administrator Credentials Successfully Synchronized:");
    println!("    - Status:       {}", outcome.action.to_uppercase());
    println!("    - Username:     {username}");
    let to_terminal = std::io::stdout().is_terminal();
    let secret_dir = db_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    println!("    - New Password: {}", password_line(&password, generated, to_terminal, secret_dir)?);
    println!("    - Role:         Administrator (Global Scope)");
    println!("    - 2FA:          cleared (enrol again after logging in)");
    println!("    - Lock:         lifted (if an administrator had locked the account)");
    println!("    - Sessions:     ended (every browser of this account logs in again)");
    if let Some(key) = outcome.rescue_key {
        let shown = reveal_secret(&key, to_terminal, secret_dir, "reset-admin-rescue-key.txt")?;
        println!("\n[!] NEW EMERGENCY RESCUE KEY GENERATED:\n    -> {shown}");
        println!("    (Please store this key in a secure offline vault/safe)");
    }
    println!("\n[*] You may now log in immediately at http://<server-ip>:8000/login.html\n{BANNER}");
    pool.close().await;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    #[cfg(unix)]
    #[test]
    fn the_secret_file_is_new_owner_only_and_never_written_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("omnia-reset-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("reset-admin-password.txt");
        // a link planted where the secret goes, pointing at a file the attacker can read
        let target = dir.join("attacker-readable.txt");
        std::fs::write(&target, "before\n").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        write_private_file(&path, "s3cret").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n", "the link target is untouched");
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_file(), "a regular file replaced the link");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "s3cret\n");
        // an old readable file is replaced by a new owner-only one
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&path, "next").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "next\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn database() -> SqlitePool {
        let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        schema::init_db(&pool).await.unwrap();
        pool
    }

    async fn stored(pool: &SqlitePool, key: &str) -> Option<String> {
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.unwrap()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test]
    async fn reset_admin_before_the_first_start_keeps_a_new_install_passive() {
        let dir = std::env::temp_dir().join(format!("omnia-reset-first-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let args = |db: &str| Args {
            username: Some("boss".into()),
            password: Some("Recovered-Pass-99!".into()),
            password_stdin: false,
            generate_rescue_key: false,
            list_users: false,
            db_path: Some(dir.join(db)),
        };
        // brand-new database: the migration sees a fresh install, then the administrator is created
        assert_eq!(run(args("fresh.db")).await, Ok(0));
        let pool = db::open(&dir.join("fresh.db")).await.unwrap();
        assert_eq!(crate::good_neighbour::recorded_listen_default(&pool).await.unwrap().as_deref(), Some(crate::config::DEFAULT_LISTEN_ADDR));
        assert!(stored(&pool, "self_defense.traps").await.is_some_and(|t| t.contains("\"decoy_ports_enabled\":false")));
        pool.close().await;
        // a database that already had an administrator before 0.3.0 is still an upgrade
        let old = db::open(&dir.join("old.db")).await.unwrap();
        schema::init_db(&old).await.unwrap();
        reset_or_create_admin(&old, "admin", "Old-Admin-Pass-42!", false).await.unwrap();
        old.close().await;
        assert_eq!(run(args("old.db")).await, Ok(0));
        let pool = db::open(&dir.join("old.db")).await.unwrap();
        assert_eq!(crate::good_neighbour::recorded_listen_default(&pool).await.unwrap().as_deref(), Some(crate::config::LEGACY_LISTEN_ADDR));
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn creates_the_administrator_that_login_accepts() {
        let pool = database().await;
        let outcome = reset_or_create_admin(&pool, "root", "Sup3r-secret", false).await.unwrap();
        assert_eq!(outcome, Outcome { action: "created", rescue_key: None });
        let row = sqlx::query("SELECT password, role, scope, tenant_id, allowed_areas FROM users WHERE username = 'root'").fetch_one(&pool).await.unwrap();
        let hash: String = row.get(0);
        assert!(passwords::is_current_format(&hash) && passwords::verify_password("Sup3r-secret", &hash));
        assert!(!passwords::verify_password("wrong", &hash));
        assert_eq!((row.get::<String, _>(1), row.get::<String, _>(2), row.get::<String, _>(3)), ("Administrator".into(), "Global".into(), "default".into()));
        assert!(row.get::<String, _>(4).contains("settings"));
        // no example site or department (session 20c)
        let place: (String, String) = sqlx::query_as("SELECT assigned_location, assigned_department FROM users WHERE username = 'root'").fetch_one(&pool).await.unwrap();
        assert_eq!(place, (String::new(), String::new()));
        assert_eq!(stored(&pool, "system_initialized").await.as_deref(), Some("true"));
        assert_eq!(stored(&pool, "recovery_key_hash").await, None);
    }

    #[tokio::test]
    async fn resets_an_existing_user_and_promotes_it() {
        let pool = database().await;
        sqlx::query("INSERT INTO users (username, password, role) VALUES ('anna', 'plain', 'Worker')").execute(&pool).await.unwrap();
        let outcome = reset_or_create_admin(&pool, "anna", "N3w-pass", false).await.unwrap();
        assert_eq!(outcome.action, "updated");
        let (hash, role): (String, String) = sqlx::query_as("SELECT password, role FROM users WHERE username = 'anna'").fetch_one(&pool).await.unwrap();
        assert!(passwords::verify_password("N3w-pass", &hash) && !passwords::verify_password("plain", &hash));
        assert_eq!(role, "Administrator");
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = 'anna'").fetch_one(&pool).await.unwrap();
        assert_eq!(users, 1);
    }

    #[tokio::test]
    async fn clears_the_two_factor_authentication_of_the_account() {
        let pool = database().await;
        sqlx::query("INSERT INTO users (username, password, role) VALUES ('anna', 'plain', 'Administrator')").execute(&pool).await.unwrap();
        crate::two_factor::ensure_tables(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_totp (username, secret_enc, enabled, created_at) VALUES ('anna', 'sb1:x', 1, '')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_totp_recovery (username, code_hash) VALUES ('anna', 'h')").execute(&pool).await.unwrap();
        assert!(crate::two_factor::is_enabled(&pool, "anna").await.unwrap());
        reset_or_create_admin(&pool, "anna", "N3w-pass", false).await.unwrap();
        assert!(!crate::two_factor::is_enabled(&pool, "anna").await.unwrap());
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_totp_recovery").fetch_one(&pool).await.unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn stores_only_the_hash_of_a_new_rescue_key() {
        let pool = database().await;
        let key = reset_or_create_admin(&pool, "admin", "pw", true).await.unwrap().rescue_key.unwrap();
        assert!(key.starts_with("OMNIA-RESCUE-"));
        let hash = stored(&pool, "recovery_key_hash").await.unwrap();
        assert!(!hash.contains(&key) && passwords::verify_password(&key, &hash));
    }

    #[tokio::test]
    async fn lists_users_like_the_python_tool() {
        let pool = database().await;
        assert!(list_users(&pool).await.unwrap().contains("(No users found in database)"));
        reset_or_create_admin(&pool, "admin", "pw", false).await.unwrap();
        let listing = list_users(&pool).await.unwrap();
        assert!(listing.contains("admin") && listing.contains("Administrator") && listing.contains("N/A") && listing.contains("Global"));
        assert!(!listing.contains("Zentrale"), "no example site for the first administrator");
    }

    #[test]
    fn parses_short_long_and_inline_options() {
        let args = parse_args(&strings(&["-u", "bob", "--password=a=b", "-r", "--db-path", "/tmp/x.db"])).unwrap();
        assert_eq!(
            args,
            Args {
                username: Some("bob".into()),
                password: Some("a=b".into()),
                password_stdin: false,
                generate_rescue_key: true,
                list_users: false,
                db_path: Some("/tmp/x.db".into())
            }
        );
        assert!(parse_args(&strings(&["--password-stdin"])).unwrap().password_stdin);
        assert!(parse_args(&strings(&["--password-stdin", "-p", "x"])).is_err());
        assert!(parse_args(&strings(&["-l"])).unwrap().list_users);
        assert!(parse_args(&strings(&["--bogus"])).is_err());
        assert!(parse_args(&strings(&["-u"])).is_err());
    }

    #[test]
    fn only_a_generated_password_is_printed_and_only_to_a_terminal() {
        let dir = std::env::temp_dir().join(format!("omnia-reset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(password_line("Typed-Secret-1", false, true, &dir).unwrap(), "(the one you gave, not shown)");
        assert_eq!(password_line("Gen-Secret-2", true, true, &dir).unwrap(), "Gen-Secret-2");
        assert!(!dir.join("reset-admin-password.txt").exists());

        let text = password_line("Gen-Secret-3", true, false, &dir).unwrap();
        assert!(!text.contains("Gen-Secret-3"), "{text}");
        let file = dir.join("reset-admin-password.txt");
        assert!(text.contains(&file.display().to_string()));
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), "Gen-Secret-3");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_reset_lifts_the_lock_of_the_account() {
        let pool = database().await;
        sqlx::query("INSERT INTO users (username, password, role) VALUES ('Anna', 'plain', 'Administrator')").execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE IF NOT EXISTS login_account_locks (username TEXT PRIMARY KEY, since REAL NOT NULL, until REAL NOT NULL)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO login_account_locks VALUES ('anna', 1, 253402300799), ('bob', 1, 253402300799)").execute(&pool).await.unwrap();
        reset_or_create_admin(&pool, "Anna", "N3w-pass", false).await.unwrap();
        let left: Vec<String> = sqlx::query_scalar("SELECT username FROM login_account_locks").fetch_all(&pool).await.unwrap();
        assert_eq!(left, ["bob"], "only the reset account is unlocked");
    }

    #[test]
    fn generated_passwords_are_long_and_different() {
        let (a, b) = (generate_password(GENERATED_PASSWORD_LEN), generate_password(GENERATED_PASSWORD_LEN));
        assert_eq!(a.len(), GENERATED_PASSWORD_LEN);
        assert!(a.bytes().all(|c| PASSWORD_ALPHABET.contains(&c)));
        assert_ne!(a, b);
    }

    #[test]
    fn generated_passwords_pass_the_rule_even_a_raised_one() {
        let default = PasswordPolicy::default();
        for _ in 0..50 {
            assert_eq!(weakness(&default, &generate_strong_password(&default, "admin"), "admin"), None);
        }
        let raised = PasswordPolicy { min_length: 40, min_classes: 4, ..PasswordPolicy::default() };
        let password = generate_strong_password(&raised, "admin");
        assert_eq!(password.len(), 40);
        assert_eq!(weakness(&raised, &password, "admin"), None);
    }

    #[test]
    fn a_weak_password_is_refused_with_its_reasons() {
        let message = weakness(&PasswordPolicy::default(), "admin123", "admin").unwrap();
        assert!(message.contains("Nothing was changed"), "{message}");
        for reason in ["too_short", "few_classes", "common", "contains_username"] {
            assert!(message.contains(reason), "{reason} missing in {message}");
        }
        assert_eq!(weakness(&PasswordPolicy::default(), "Tram-Verde-Lago-42", "admin"), None);
        let off = PasswordPolicy { enabled: false, ..PasswordPolicy::default() };
        assert_eq!(weakness(&off, "pw", "admin"), None);
    }

    #[tokio::test]
    async fn the_command_reads_the_stored_rule() {
        let pool = database().await;
        assert_eq!(password_policy::load(&pool).await, PasswordPolicy::default());
        let off = PasswordPolicy { enabled: false, ..PasswordPolicy::default() };
        crate::self_defense_store::save(&pool, password_policy::SECTION, &off).await.unwrap();
        assert_eq!(weakness(&password_policy::load(&pool).await, "pw", "admin"), None);
    }
}

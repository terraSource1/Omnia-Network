// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the entry command and the environment of a run. `entry_command` is a JSON array of
//! strings; its first element is a file inside `app/` or one of the fixed interpreters, found
//! in /usr/bin or /usr/local/bin. Never a shell, never a PATH lookup. Contract: spec §Data,
//! §Run environment.

use std::path::{Component, Path, PathBuf};

pub const INTERPRETERS: &[&str] = &["python3", "node", "java", "bun", "deno"];
const INTERPRETER_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin"];
const MAX_ARGS: usize = 64;
const MAX_ARG_BYTES: usize = 4096;

/// `PATH` of every run.
pub const RUN_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The program to execute and the full argv (argv[0] included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub program: PathBuf,
    pub argv: Vec<String>,
}

/// Parses and resolves `entry_json` against `app_dir`; the error is the `bad_entry_command` cause.
pub fn resolve(entry_json: &str, app_dir: &Path) -> Result<Entry, &'static str> {
    let argv: Vec<String> = serde_json::from_str(entry_json).map_err(|_| "not_a_string_list")?;
    if argv.is_empty() || argv.len() > MAX_ARGS {
        return Err("bad_length");
    }
    if argv.iter().any(|a| a.len() > MAX_ARG_BYTES || a.contains('\0')) {
        return Err("bad_argument");
    }
    let first = argv[0].as_str();
    let program = if INTERPRETERS.contains(&first) {
        interpreter(first).ok_or("interpreter_missing")?
    } else {
        app_file(first, app_dir)?
    };
    Ok(Entry { program, argv })
}

fn interpreter(name: &str) -> Option<PathBuf> {
    INTERPRETER_DIRS.iter().map(|dir| Path::new(dir).join(name)).find(|p| p.is_file())
}

/// A relative path of plain names to an executable regular file inside `app_dir`.
fn app_file(relative: &str, app_dir: &Path) -> Result<PathBuf, &'static str> {
    let path = Path::new(relative);
    if relative.is_empty() || relative.contains('\\') || !path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err("bad_program_path");
    }
    let full = app_dir.join(path);
    let meta = std::fs::symlink_metadata(&full).map_err(|_| "program_missing")?;
    if !meta.is_file() {
        return Err("program_missing");
    }
    let real = full.canonicalize().map_err(|_| "program_missing")?;
    let root = app_dir.canonicalize().map_err(|_| "program_missing")?;
    if !real.starts_with(&root) {
        return Err("bad_program_path");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err("program_not_executable");
        }
    }
    Ok(full)
}

/// The whole environment of a run (nothing of the server's is inherited).
pub fn environment(work_dir: &Path, token: &str, proxy_port: u16) -> Vec<(String, String)> {
    let proxy = format!("http://omnia:{token}@127.0.0.1:{proxy_port}");
    let work = work_dir.to_string_lossy().into_owned();
    let mut env = vec![
        ("PATH".to_string(), RUN_PATH.to_string()),
        ("HOME".to_string(), work.clone()),
        ("TMPDIR".to_string(), work_dir.join("tmp").to_string_lossy().into_owned()),
        ("LANG".to_string(), "C.UTF-8".to_string()),
        ("OMNIA_SHIELD_TOKEN".to_string(), token.to_string()),
        ("OMNIA_SHIELD_URL".to_string(), format!("http://127.0.0.1:{proxy_port}/_omnia")),
    ];
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        env.push((name.to_string(), proxy.clone()));
    }
    for name in ["NO_PROXY", "no_proxy"] {
        env.push((name.to_string(), "127.0.0.1,localhost".to_string()));
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-shield-entry-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("main.py"), "print(1)").unwrap();
        std::fs::write(dir.join("bin/run"), "#!/usr/bin/python3\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("bin/run"), std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(dir.join("main.py"), std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        dir
    }

    #[test]
    fn interpreters_resolve_by_absolute_path_and_app_files_stay_inside() {
        let dir = app("ok");
        if Path::new("/usr/bin/python3").is_file() {
            let entry = resolve(r#"["python3","main.py","--x"]"#, &dir).unwrap();
            assert_eq!(entry.program, PathBuf::from("/usr/bin/python3"));
            assert_eq!(entry.argv, vec!["python3", "main.py", "--x"]);
        }
        assert_eq!(resolve(r#"["bin/run"]"#, &dir).unwrap().program, dir.join("bin/run"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shells_paths_and_bad_lists_are_refused() {
        let dir = app("bad");
        for (entry, code) in [
            (r#"["sh","-c","id"]"#, "program_missing"),
            (r#"["/bin/sh"]"#, "bad_program_path"),
            (r#"["../../etc/passwd"]"#, "bad_program_path"),
            (r#"["./bin/run"]"#, "bad_program_path"),
            (r#"["bin\\run"]"#, "bad_program_path"),
            (r#"["main.py"]"#, "program_not_executable"),
            (r#"["bin"]"#, "program_missing"),
            (r#"[]"#, "bad_length"),
            (r#"["python3", 1]"#, "not_a_string_list"),
            (r#""python3 main.py""#, "not_a_string_list"),
            ("[\"python3\",\"a\\u0000b\"]", "bad_argument"),
        ] {
            assert_eq!(resolve(entry, &dir), Err(code), "{entry}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_environment_holds_only_the_contract_variables() {
        let env = environment(Path::new("/r/work"), &"a".repeat(64), 8790);
        let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            vec!["PATH", "HOME", "TMPDIR", "LANG", "OMNIA_SHIELD_TOKEN", "OMNIA_SHIELD_URL", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"]
        );
        assert!(env.contains(&("HTTPS_PROXY".into(), format!("http://omnia:{}@127.0.0.1:8790", "a".repeat(64)))));
        assert!(env.contains(&("TMPDIR".into(), "/r/work/tmp".into())));
    }
}

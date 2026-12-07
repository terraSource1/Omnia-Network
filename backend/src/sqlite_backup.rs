// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SQLite's online-backup API, as Python's `Connection.backup()`: a consistent page-for-page
//! copy of a live database, taken while other connections keep reading and writing it.

use libsqlite3_sys as ffi;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;

/// How long the copy waits for writers to release the source, like sqlx's default.
const BUSY_TIMEOUT_MS: i32 = 5000;

/// A connection opened and closed here, outside sqlx, so the copy can run on a blocking thread.
struct Handle(*mut ffi::sqlite3);

impl Handle {
    fn open(path: &Path, flags: i32) -> Result<Handle, String> {
        let name = CString::new(path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        let mut db = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated and outlives the call; `db` receives the handle,
        // which sqlite3_open_v2 sets even on failure so that it can be closed.
        let rc = unsafe { ffi::sqlite3_open_v2(name.as_ptr(), &mut db, flags, ptr::null()) };
        let handle = Handle(db);
        if rc != ffi::SQLITE_OK {
            return Err(handle.error());
        }
        // SAFETY: `db` is an open connection owned by `handle`.
        unsafe { ffi::sqlite3_busy_timeout(db, BUSY_TIMEOUT_MS) };
        Ok(handle)
    }

    fn error(&self) -> String {
        if self.0.is_null() {
            return "out of memory".into();
        }
        // SAFETY: sqlite3_errmsg returns a NUL-terminated string owned by the open connection.
        unsafe { CStr::from_ptr(ffi::sqlite3_errmsg(self.0)) }.to_string_lossy().into_owned()
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is closed once; no statement or backup object outlives it.
        unsafe { ffi::sqlite3_close(self.0) };
    }
}

fn copy_blocking(src: &Path, dst: &Path) -> Result<(), String> {
    // read-write, as Python's sqlite3.connect: a read-only connection to a WAL database
    // creates its -wal/-shm files and cannot remove them when it closes
    let source = Handle::open(src, ffi::SQLITE_OPEN_READWRITE)?;
    let target = Handle::open(dst, ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE)?;
    let main = c"main".as_ptr();
    // SAFETY: both connections are open and used only by this thread; the backup object is
    // finished before they are dropped.
    let rc = unsafe {
        let backup = ffi::sqlite3_backup_init(target.0, main, source.0, main);
        if backup.is_null() {
            ffi::sqlite3_errcode(target.0)
        } else {
            ffi::sqlite3_backup_step(backup, -1);
            // reports any step failure (BUSY, LOCKED, I/O) and records it on the target
            ffi::sqlite3_backup_finish(backup)
        }
    };
    if rc != ffi::SQLITE_OK {
        return Err(target.error());
    }
    Ok(())
}

/// Copies the whole `src` database over `dst` (created when missing), like
/// `src_conn.backup(dst_conn)` in one step, on a blocking thread.
pub async fn copy_database(src: &Path, dst: &Path) -> Result<(), String> {
    let (src, dst): (PathBuf, PathBuf) = (src.into(), dst.into());
    tokio::task::spawn_blocking(move || copy_blocking(&src, &dst)).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{ConnectOptions, Connection};

    #[tokio::test]
    async fn copies_tables_and_rows() {
        let dir = std::env::temp_dir().join(format!("omnia_backup_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (src, dst) = (dir.join("src.db"), dir.join("dst.db"));
        let mut conn = SqliteConnectOptions::new().filename(&src).create_if_missing(true).connect().await.unwrap();
        sqlx::query("PRAGMA journal_mode=WAL").execute(&mut conn).await.unwrap();
        sqlx::query("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)").execute(&mut conn).await.unwrap();
        sqlx::query("INSERT INTO t (name) VALUES ('a'), ('b')").execute(&mut conn).await.unwrap();

        // the source stays open, as the live database does
        copy_database(&src, &dst).await.unwrap();

        let mut copy = SqliteConnectOptions::new().filename(&dst).connect().await.unwrap();
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM t").fetch_one(&mut copy).await.unwrap();
        assert_eq!(count, 2);
        copy.close().await.unwrap();
        conn.close().await.unwrap();
        // copying a closed WAL database leaves no -wal/-shm behind
        copy_database(&dst, &dir.join("again.db")).await.unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["again.db", "dst.db", "src.db"]);
        assert!(copy_database(&dir.join("missing.db"), &dst).await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

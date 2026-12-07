// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Small read-only registry helpers (KEY_READ handles, closed on drop). Uncompiled on Linux.

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegOpenKeyExW and is closed exactly once here.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Opens `root\path` for reading (an empty `path` opens `root` itself).
    pub fn open(root: HKEY, path: &str) -> Option<Key> {
        let wide_path = super::wide(path);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `wide_path` is NUL-terminated; `key` receives a handle closed by `Drop`.
        (unsafe { RegOpenKeyExW(root, wide_path.as_ptr(), 0, KEY_READ, &mut key) } == ERROR_SUCCESS).then_some(Key(key))
    }

    /// Names of the direct subkeys, at most `max`.
    pub fn subkeys(&self, max: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut index = 0u32;
        while out.len() < max {
            let mut name: Vec<u16> = vec![0; 256];
            let mut len = name.len() as u32;
            // SAFETY: `name` holds `len` UTF-16 units; the optional out-parameters are null.
            let status = unsafe {
                RegEnumKeyExW(self.0, index, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
            };
            if status != ERROR_SUCCESS {
                break;
            }
            index += 1;
            out.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        out
    }

    /// A REG_SZ value of `subkey` (empty: this key), up to 511 UTF-16 units.
    pub fn string(&self, subkey: &str, name: &str) -> Option<String> {
        let subkey = super::wide(subkey);
        let name = super::wide(name);
        let mut buf: Vec<u16> = vec![0; 512];
        let mut size: u32 = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `size` bytes; RegGetValueW writes at most that and NUL-terminates REG_SZ.
        let status = unsafe { RegGetValueW(self.0, subkey.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
        (status == ERROR_SUCCESS).then(|| super::from_wide(&buf))
    }

    /// A REG_DWORD value of `subkey` (empty: this key).
    pub fn dword(&self, subkey: &str, name: &str) -> Option<u32> {
        let subkey = super::wide(subkey);
        let name = super::wide(name);
        let mut value: u32 = 0;
        let mut size: u32 = 4;
        // SAFETY: `value` is 4 bytes and that size is passed; RRF_RT_REG_DWORD refuses other types.
        let status = unsafe { RegGetValueW(self.0, subkey.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut value as *mut u32).cast(), &mut size) };
        (status == ERROR_SUCCESS).then_some(value)
    }

    /// A value that may be REG_SZ or REG_DWORD (policy tools write either), as text.
    pub fn text(&self, subkey: &str, name: &str) -> Option<String> {
        self.string(subkey, name).or_else(|| self.dword(subkey, name).map(|n| n.to_string()))
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Key files at rest on every system (session 13): `secret.key`, the Ed25519 signing key and the
//! first-run setup code.
//!
//! Unix (Linux, macOS): the file bytes are stored as they are, with owner-only modes (file 0600,
//! folder 0700). Existing key files load unchanged.
//!
//! Windows: the bytes are sealed with DPAPI (`CryptProtectData`, user scope of the account the
//! service runs as) behind the `OMNIA-DPAPI1` header, and file and folder get a protected ACL that
//! grants access only to their owner (the service account), SYSTEM and Administrators. A key file
//! without the header (copied from another system) still loads; its ACL is tightened.

use std::path::Path;

/// First bytes of a DPAPI-sealed key file.
pub const DPAPI_MAGIC: &[u8] = b"OMNIA-DPAPI1\n";

/// True when the stored bytes are a DPAPI-sealed key file.
pub fn is_dpapi(stored: &[u8]) -> bool {
    stored.starts_with(DPAPI_MAGIC)
}

/// The bytes to write for a new key file: sealed with DPAPI on Windows, unchanged elsewhere.
pub fn wrap(plain: &[u8]) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        let mut out = DPAPI_MAGIC.to_vec();
        out.extend_from_slice(&windows_impl::protect(plain)?);
        Ok(out)
    }
    #[cfg(not(windows))]
    Ok(plain.to_vec())
}

/// The key bytes of a stored key file: DPAPI-sealed files are opened (Windows only), files
/// without the header are returned as they are.
pub fn unwrap(stored: &[u8]) -> Result<Vec<u8>, String> {
    let Some(sealed) = stored.strip_prefix(DPAPI_MAGIC) else {
        return Ok(stored.to_vec());
    };
    #[cfg(windows)]
    return windows_impl::unprotect(sealed);
    #[cfg(not(windows))]
    {
        let _ = sealed;
        Err("sealed with Windows DPAPI: it can be opened only by the Windows account that created it".to_string())
    }
}

/// Owner-only access to a key folder (0700; Windows: owner, SYSTEM, Administrators).
pub fn restrict_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{} not made private: {e}", path.display()))
    }
    #[cfg(windows)]
    return windows_impl::set_dacl(path, windows_impl::DIR_SDDL);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Owner-only access to a key file (0600; Windows: owner, SYSTEM, Administrators).
pub fn restrict_file(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("{} not made private: {e}", path.display()))
    }
    #[cfg(windows)]
    return windows_impl::set_dacl(path, windows_impl::FILE_SDDL);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    /// Protected DACL (no inherited entries): full access for the owner (OW, the account that
    /// created the file), SYSTEM and Administrators; the folder passes it on to new files.
    pub const DIR_SDDL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    pub const FILE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

    fn input_blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, String> {
        let len = u32::try_from(data.len()).map_err(|_| "key file too large".to_string())?;
        Ok(CRYPT_INTEGER_BLOB { cbData: len, pbData: data.as_ptr() as *mut u8 })
    }

    /// Copies a DPAPI output buffer, wipes it and gives it back to the system.
    fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if blob.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: DPAPI returned a LocalAlloc buffer of cbData bytes that this function owns
        unsafe {
            let out = std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec();
            std::ptr::write_bytes(blob.pbData, 0, blob.cbData as usize);
            LocalFree(blob.pbData as HLOCAL);
            out
        }
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let input = input_blob(plain)?;
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: input points to `plain` for the duration of the call; output is filled by DPAPI
        let ok = unsafe { CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output) };
        if ok == 0 {
            return Err(format!("DPAPI CryptProtectData failed: {}", std::io::Error::last_os_error()));
        }
        Ok(take(output))
    }

    pub fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
        let input = input_blob(sealed)?;
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `protect`; no description is requested
        let ok = unsafe { CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output) };
        if ok == 0 {
            return Err(format!(
                "DPAPI CryptUnprotectData failed (key file created by another Windows account?): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(take(output))
    }

    pub fn set_dacl(path: &Path, sddl: &str) -> Result<(), String> {
        let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: both strings are NUL-terminated; the descriptor is freed below
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide_sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) } == 0 {
            return Err(format!("security descriptor not built: {}", std::io::Error::last_os_error()));
        }
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut::<ACL>());
        // SAFETY: descriptor is valid until LocalFree; dacl points into it
        let result = unsafe {
            if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
                Err(format!("security descriptor has no DACL: {}", std::io::Error::last_os_error()))
            } else {
                let code = SetNamedSecurityInfoW(
                    wide_path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null(),
                );
                if code == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(format!("{} not made private: {}", path.display(), std::io::Error::from_raw_os_error(code as i32)))
                }
            }
        };
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        unsafe { LocalFree(descriptor as HLOCAL) };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_files_load_unchanged() {
        assert_eq!(unwrap(b"c2VjcmV0").unwrap(), b"c2VjcmV0");
        assert!(!is_dpapi(b"c2VjcmV0"));
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_stores_bytes_as_they_are_and_refuses_dpapi_files() {
        assert_eq!(wrap(b"key").unwrap(), b"key");
        let mut sealed = DPAPI_MAGIC.to_vec();
        sealed.extend_from_slice(b"blob");
        assert!(unwrap(&sealed).unwrap_err().contains("DPAPI"));
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip_hides_the_key() {
        let key = [7u8; 32];
        let stored = wrap(&key).unwrap();
        assert!(is_dpapi(&stored));
        assert!(!stored.windows(32).any(|w| w == key));
        assert_eq!(unwrap(&stored).unwrap(), key);
        let mut tampered = stored.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(unwrap(&tampered).is_err());
    }

    #[test]
    fn restricted_files_stay_readable_by_their_owner() {
        let dir = std::env::temp_dir().join(format!("omnia-key-protect-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        restrict_dir(&dir).unwrap();
        let file = dir.join("k");
        std::fs::write(&file, b"x").unwrap();
        restrict_file(&file).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"x");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

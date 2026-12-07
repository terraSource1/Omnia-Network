// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The data folder (`C:\ProgramData\Omnia Agent`: token, config, queue) must belong to SYSTEM or
//! Administrators and grant access to nobody else. `install_agent.ps1` sets this up before
//! enrolment; the agent checks it on every start and refuses to run otherwise (a folder another
//! user can write to would let that user swap the config, the server key or the queue).
//! Uncompiled on Linux.

use std::path::Path;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    GetAce, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID,
};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// SYSTEM or the local Administrators group.
///
/// SAFETY: `sid` must point to a valid SID.
unsafe fn trusted(sid: PSID) -> bool {
    !sid.is_null() && (IsWellKnownSid(sid, WinLocalSystemSid) != 0 || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0)
}

/// Ok when the owner is SYSTEM/Administrators and every "allow" entry of the DACL names one of them.
pub fn check_private_dir(dir: &Path) -> Result<(), String> {
    let shown = dir.display().to_string();
    let wide = super::wide(&shown);
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; the out pointers are valid locals; the descriptor that
    // owns `owner` and `dacl` is freed with LocalFree once, after the last use of both.
    unsafe {
        let status = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if status != ERROR_SUCCESS {
            return Err(format!("{shown}: permissions not readable (error {status}); run install_agent.ps1"));
        }
        let result = check(owner, dacl);
        LocalFree(descriptor);
        result.map_err(|why| format!("{shown}: {why}; the agent does not start (run install_agent.ps1 again)"))
    }
}

/// SAFETY: `owner` and `dacl` come from one GetNamedSecurityInfoW call and are still alive.
unsafe fn check(owner: PSID, dacl: *mut ACL) -> Result<(), String> {
    if !trusted(owner) {
        return Err("owner is not SYSTEM or Administrators".into());
    }
    if dacl.is_null() {
        return Err("no access list (everyone has access)".into());
    }
    for index in 0..u32::from((*dacl).AceCount) {
        let mut ace = std::ptr::null_mut();
        if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
            return Err("access list not readable".into());
        }
        let header = &*(ace as *const ACE_HEADER);
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                // ACCESS_ALLOWED_ACE: header (4 bytes), mask (4 bytes), then the SID
                let sid = (ace as *mut u8).add(8) as PSID;
                if !trusted(sid) {
                    return Err("access granted to someone other than SYSTEM or Administrators".into());
                }
            }
            _ => return Err("unexpected access entry".into()),
        }
    }
    Ok(())
}

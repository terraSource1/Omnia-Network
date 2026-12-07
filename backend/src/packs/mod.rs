// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Customisation packs (session 19g part C): what one customer asks for beyond the shared program,
//! shipped as **data signed by TerraSource, never code** (docs/CUSTOM_PACKS.md).
//!
//! A pack may hold only: the logo (PNG or WebP) and colours, tailored sector templates, SNMP
//! templates, device recognition rules and an allow-list of settings. Every entry is validated by
//! the same checks as Omnia's own data; anything else refuses the whole pack. Installed packs live
//! in `data/packs/<pack_id>/<version>/`, outside the update payload, so no update removes them.
//!
//! - `format`: the `OMNIAPK1` file; `transport`: the imported tar (pack + `.sig`);
//! - `envelope`: optional encryption for one installation (X25519 + HKDF-SHA256 + ChaCha20-Poly1305);
//! - `validate`: the check of every entry; `install`: install, list, remove, rollback;
//! - `routes`: `/api/updates/packs...` (Admin); `cli`: `pack build` and `sign --pack`.
//!
//! The signature is the release key's, over `signing::PACK_SIGNATURE_DOMAIN` + the file, so a pack
//! signature never passes as a manifest or rules signature and vice versa.

pub mod cli;
pub mod envelope;
pub mod format;
pub mod install;
pub mod routes;
pub mod transport;
pub mod validate;

/// Installed packs, relative to the project root.
pub const PACKS_DIR: &str = "data/packs";

/// Why a pack was refused: fixed codes (`{"detail","code","error"}` of the routes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    TooLarge,
    DiskFull,
    Busy,
    /// The imported file is not a tar of exactly one pack and its `.sig`.
    BadBundle,
    BadSignature,
    WrongInstallation,
    DecryptFailed,
    /// Not a pack, broken structure or header.
    BadPack,
    /// An entry path a pack may not hold (the path, for the Admin).
    EntryNotAllowed(String),
    /// An allowed entry whose content failed its check (the path).
    EntryInvalid(String),
    NotNewer,
    NotFound,
    InstallFailed,
    Storage,
    InvalidInput,
}

impl PackError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::DiskFull => "disk_full",
            Self::Busy => "busy",
            Self::BadBundle => "bad_bundle",
            Self::BadSignature => "bad_signature",
            Self::WrongInstallation => "pack_wrong_installation",
            Self::DecryptFailed => "pack_decrypt_failed",
            Self::BadPack => "bad_pack",
            Self::EntryNotAllowed(_) => "pack_entry_not_allowed",
            Self::EntryInvalid(_) => "pack_entry_invalid",
            Self::NotNewer => "not_newer",
            Self::NotFound => "not_found",
            Self::InstallFailed => "install_failed",
            Self::Storage => "storage_error",
            Self::InvalidInput => "invalid_input",
        }
    }

    /// The entry a refusal is about, if any.
    pub fn entry(&self) -> Option<&str> {
        match self {
            Self::EntryNotAllowed(p) | Self::EntryInvalid(p) => Some(p),
            _ => None,
        }
    }
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.entry() {
            Some(entry) => write!(f, "{} ({entry})", self.code()),
            None => f.write_str(self.code()),
        }
    }
}

/// Every refusal code a pack route can answer (texts: `updates.packs.error.<code>` in the page).
pub const ERROR_CODES: [&str; 15] = [
    "too_large",
    "disk_full",
    "busy",
    "bad_bundle",
    "bad_signature",
    "pack_wrong_installation",
    "pack_decrypt_failed",
    "bad_pack",
    "pack_entry_not_allowed",
    "pack_entry_invalid",
    "not_newer",
    "not_found",
    "install_failed",
    "storage_error",
    "invalid_input",
];

/// Puts the installed packs' templates and rules in use (startup; `install` after each change).
pub fn reload(root: &std::path::Path) {
    install::reload(root);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_listed() {
        let all = [
            PackError::TooLarge,
            PackError::DiskFull,
            PackError::Busy,
            PackError::BadBundle,
            PackError::BadSignature,
            PackError::WrongInstallation,
            PackError::DecryptFailed,
            PackError::BadPack,
            PackError::EntryNotAllowed(String::new()),
            PackError::EntryInvalid(String::new()),
            PackError::NotNewer,
            PackError::NotFound,
            PackError::InstallFailed,
            PackError::Storage,
            PackError::InvalidInput,
        ];
        let codes: Vec<&str> = all.iter().map(PackError::code).collect();
        assert_eq!(codes, ERROR_CODES);
    }
}

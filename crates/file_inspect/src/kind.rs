// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed catalogue of findings: id, severity and a short English title. The id never
//! changes (it is stored in threats and is the locale key `fileinspect.<id>`).

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

macro_rules! kinds {
    ($($variant:ident => ($id:literal, $severity:ident, $title:literal),)*) => {
        /// What a detector found.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Kind { $($variant,)* }

        impl Kind {
            pub const ALL: &'static [Kind] = &[$(Kind::$variant,)*];

            /// The fixed id (`pdf_javascript`, ...).
            pub fn id(self) -> &'static str {
                match self { $(Kind::$variant => $id,)* }
            }

            pub fn severity(self) -> Severity {
                match self { $(Kind::$variant => Severity::$severity,)* }
            }

            /// Short English title (logs and the API fallback text).
            pub fn title(self) -> &'static str {
                match self { $(Kind::$variant => $title,)* }
            }
        }
    };
}

kinds! {
    PdfJavascript => ("pdf_javascript", High, "PDF contains JavaScript"),
    PdfAutoAction => ("pdf_auto_action", Medium, "PDF runs an action when it is opened (/OpenAction, /AA)"),
    PdfLaunch => ("pdf_launch", High, "PDF can launch a program (/Launch)"),
    PdfEmbeddedFile => ("pdf_embedded_file", Medium, "PDF carries an embedded file"),
    PdfEmbeddedExecutable => ("pdf_embedded_executable", Critical, "PDF carries an embedded Windows program"),
    PdfUriRawIp => ("pdf_uri_raw_ip", Medium, "PDF links to a raw IP address"),
    PdfObfuscatedName => ("pdf_obfuscated_name", High, "PDF hides keywords with #xx escapes"),
    OfficeVbaMacros => ("office_vba_macros", Medium, "Office document contains VBA macros"),
    OfficeAutoexecMacro => ("office_autoexec_macro", High, "Office macro runs automatically when the document opens or closes"),
    OfficeMacroShell => ("office_macro_shell", High, "Office macro starts programs or downloads files"),
    OfficeExternalTemplate => ("office_external_template", High, "Office document loads an external template"),
    OfficeExternalObject => ("office_external_object", Medium, "Office document links an external object"),
    OfficeProtocolHandler => ("office_protocol_handler", Critical, "Office document calls a Windows protocol handler (ms-msdt, search-ms, mhtml)"),
    OfficeDde => ("office_dde", High, "Office document uses DDE to run commands"),
    OfficeEmbeddedPackage => ("office_embedded_package", High, "Office document embeds a program or script"),
    ImageTrailingData => ("image_trailing_data", Medium, "Image has hidden data after its end"),
    ImagePolyglot => ("image_polyglot", High, "Image is also an archive, a program or a script"),
    ImageMetadataScript => ("image_metadata_script", High, "Image metadata contains script code"),
    DisguisedExtension => ("disguised_extension", High, "File name says image or document but the content is a Windows program"),
    LuaLoadEncoded => ("lua_load_encoded", High, "Lua script runs encoded code (loadstring/load)"),
    LuaOsExecute => ("lua_os_execute", Medium, "Lua script runs system commands (os.execute)"),
    LuaIoPopen => ("lua_io_popen", Medium, "Lua script starts programs (io.popen)"),
    LuaFfi => ("lua_ffi", Medium, "Lua script calls native code (ffi)"),
    LuaNetworkDownload => ("lua_network_download", Medium, "Lua script downloads from the network"),
    LuaObfuscated => ("lua_obfuscated", High, "Lua script is heavily obfuscated"),
    LuaBytecode => ("lua_bytecode", Medium, "Compiled Lua bytecode"),
    LuaJitBytecode => ("lua_luajit_bytecode", Medium, "Compiled LuaJIT bytecode"),
    LuaMalwareTrio => ("lua_malware_trio", Critical, "Lua interpreter (luajit.exe / lua51.dll) next to an obfuscated Lua script"),
    PsEncodedCommand => ("ps_encoded_command", High, "PowerShell encoded command"),
    PsDownloadExecute => ("ps_download_execute", High, "PowerShell downloads and runs code"),
    PsAmsiBypass => ("ps_amsi_bypass", Critical, "PowerShell AMSI bypass"),
    PsHiddenWindow => ("ps_hidden_window", Medium, "PowerShell started hidden, without profile"),
    WshShell => ("wsh_shell", Medium, "VBScript/JScript runs programs (WScript.Shell, ActiveXObject)"),
    WshDownloadExecute => ("wsh_download_execute", High, "VBScript/JScript downloads and runs a file"),
    WshEncoded => ("wsh_encoded", High, "Encoded VBScript/JScript (.vbe/.jse)"),
    BatchDownload => ("batch_download", Medium, "Batch file downloads files (certutil, bitsadmin)"),
    BatchRunKey => ("batch_run_key", Medium, "Batch file adds a program to the Windows Run key"),
    ShadowCopyDelete => ("shadow_copy_delete", Critical, "Script deletes shadow copies or backups (ransomware behaviour)"),
    PyExecEncoded => ("py_exec_encoded", High, "Python script runs encoded code"),
    PyDownloadExecute => ("py_download_execute", High, "Python script downloads and runs a program"),
    JsEvalEncoded => ("js_eval_encoded", High, "JavaScript runs encoded code (eval, Function)"),
    JsChildProcessDownload => ("js_child_process_download", High, "Node.js script downloads and runs a program"),
    DecompressionBomb => ("decompression_bomb", Medium, "Compressed content far larger than the file (decompression bomb)"),
}

impl Kind {
    /// The locale key of the plain-language explanation.
    pub fn explanation_key(self) -> String {
        format!("fileinspect.{}", self.id())
    }
}

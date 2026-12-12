// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The Windows service "OmniaAgent". Runs as LocalSystem: it must read any file in the chosen
//! scan folders and the Security event log, which a lesser account cannot; it only reads (no
//! command, no change, no upload). Automatic start; on a crash the service manager restarts it
//! after 1 minute, twice, then waits (failure count reset after a day). Install/uninstall need an
//! Administrator prompt. Start, stop and a failed start are written to the Application log
//! (`win::events`) and to `agent.log`. Uncompiled on Linux.

use crate::config::{self, Config};
use crate::runner::Agent;
use crate::win::events::{self, Entry};
use std::ffi::{OsStr, OsString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows_service::service::{
    ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "OmniaAgent";
const DISPLAY_NAME: &str = "Omnia Agent";
const DESCRIPTION: &str = "Omnia endpoint agent: scans chosen folders with Omnia's signed rules and reports results. Never uploads files.";

define_windows_service!(ffi_service_main, service_main);

pub fn run_dispatcher() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| format!("service dispatcher: {e}"))
}

fn status(state: ServiceState, accept: ServiceControlAccept, exit: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_main(_arguments: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let handler_stop = stop.clone();
    let handle = match service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            handler_stop.store(true, Ordering::Relaxed);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) {
        Ok(handle) => handle,
        Err(_) => return,
    };
    // Running at once: the service manager does not wait on the configuration and the first round
    let _ = handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0));
    // on Windows both are %ProgramData%\Omnia Agent (config::pick_windows_dir)
    let (config_dir, dir) = (config::config_dir(), config::data_dir());
    let exit = match Config::load(&config_dir).and_then(|c| config::load_token(&config_dir).and_then(|t| Agent::new(&dir, c, &t))) {
        Ok(mut agent) => {
            events::write(Entry::Started, &format!("Omnia agent {} started (folder {}).", crate::AGENT_VERSION, dir.display()));
            agent.run(stop.clone());
            events::write(Entry::Stopped, &format!("Omnia agent {} stopped.", crate::AGENT_VERSION));
            0
        }
        // not enrolled / config damaged: stop with an error code the service manager shows, and say why
        Err(e) => {
            let text = format!("Omnia agent not started: {e}. Run the install command from Omnia again.");
            crate::log::line(&dir, &text);
            events::write(Entry::NotStarted, &text);
            1
        }
    };
    let _ = handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), exit));
}

pub fn install() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("service manager (run as Administrator): {e}"))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START).map_err(|e| format!("service not created: {e}"))?;
    let _ = service.set_description(DESCRIPTION);
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) };
    let none = ServiceAction { action_type: ServiceActionType::None, delay: Duration::ZERO };
    let recovery = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart, none]),
    };
    service.update_failure_actions(recovery).map_err(|e| format!("service recovery actions not set: {e}"))?;
    service.start(&[] as &[&OsStr]).map_err(|e| format!("service created but not started: {e}"))?;
    Ok(format!("service {SERVICE_NAME} installed and started"))
}

pub fn uninstall() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|e| format!("service manager (run as Administrator): {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)
        .map_err(|e| format!("service not found: {e}"))?;
    if service.query_status().map(|s| s.current_state != ServiceState::Stopped).unwrap_or(false) {
        let _ = service.stop();
        for _ in 0..30 {
            if service.query_status().map(|s| s.current_state == ServiceState::Stopped).unwrap_or(true) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    // the firewall rules Omnia added never expire on Windows: they go with the agent
    crate::response::uninstall(&config::data_dir());
    service.delete().map_err(|e| format!("service not deleted: {e}"))?;
    Ok(format!("service {SERVICE_NAME} removed (the data folder {} is left for the uninstall script)", config::data_dir().display()))
}

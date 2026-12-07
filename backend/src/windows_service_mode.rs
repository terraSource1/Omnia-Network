// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `omnia_backend_rust service`: Omnia under the Windows Service Control Manager (session 13).
//!
//! The service is installed and removed by `backend/deploy/windows/install_service.ps1` and
//! `uninstall_service.ps1`, never by this code. A Stop or Shutdown request ends the server the
//! same way Ctrl-C does (graceful HTTP shutdown, calendar scheduler stopped). The log goes to
//! `logs\omnia_service.log` under the project folder, which is also the working directory.

use std::ffi::OsString;
use std::sync::Mutex;
use std::time::Duration;
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

pub const ARG: &str = "service";
/// Must match the name the install script gives the service.
pub const SERVICE_NAME: &str = "Omnia";
const LOG_FILE: &str = "omnia_service.log";
/// How long the SCM waits for the start and the stop (database open, graceful shutdown).
const WAIT_HINT: Duration = Duration::from_secs(30);

define_windows_service!(ffi_service_main, service_main);

/// Hands this thread to the Service Control Manager until the service stops.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        // the log may not be set up yet: the event is all the SCM keeps
        eprintln!("Omnia service failed: {e}");
    }
}

fn report(status: &ServiceStatusHandle, state: ServiceState, exit_code: u32) -> windows_service::Result<()> {
    let controls_accepted = if state == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() };
    let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
    status.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: if pending { WAIT_HINT } else { Duration::default() },
        process_id: None,
    })
}

fn run_service() -> Result<(), Box<dyn std::error::Error>> {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let stop_tx = Mutex::new(Some(stop_tx));
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    report(&status, ServiceState::StartPending, 0)?;

    // services start in System32: relative paths (data\scans_sandbox, ...) need the project folder
    let root = omnia_backend_rust::config::Settings::load().project_root;
    let log_dir = root.join("logs");
    let _ = std::fs::create_dir_all(&log_dir);
    let _ = std::env::set_current_dir(&root);
    let log_file = std::fs::OpenOptions::new().create(true).append(true).open(log_dir.join(LOG_FILE)).ok();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    report(&status, ServiceState::Running, 0)?;
    let result = runtime.block_on(crate::run(
        async move {
            let _ = stop_rx.await;
        },
        log_file,
    ));
    report(&status, ServiceState::StopPending, 0)?;
    // background tasks (monitors, feeds) end with the runtime, without blocking the stop
    runtime.shutdown_timeout(Duration::from_secs(5));
    let exit_code = match &result {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("Omnia service stopped with an error: {e}");
            1
        }
    };
    report(&status, ServiceState::Stopped, exit_code)?;
    Ok(())
}

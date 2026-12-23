//! Windows service control: report status to the SCM and stop the server on request.
use crate::{owner::Owner, server};
use anyhow::{Context, Result};
use bydlo_ipc::{WINDOWS_SERVICE, limits};
use bydlo_runtime::safety::SafetyPolicy;
use std::{
    ffi::OsString,
    sync::{Mutex, OnceLock},
};
use tokio::sync::oneshot;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

static CONFIG: OnceLock<(Owner, SafetyPolicy)> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub(crate) fn run(owner: Owner, policy: SafetyPolicy) -> Result<()> {
    let _ = CONFIG.set((owner, policy));
    service_dispatcher::start(WINDOWS_SERVICE, ffi_service_main)
        .context("bydlo-helper serve must be started by the service manager")
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        // A stop first cancels a start in progress and rolls it back.
        wait_hint: limits::app(limits::TUN_STOP),
        process_id: None,
    }
}

fn service_main(_: Vec<OsString>) {
    let Some((owner, policy)) = CONFIG.get().cloned() else {
        return;
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let stop = Mutex::new(Some(stop));
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(stop) = stop.lock().ok().and_then(|mut s| s.take()) {
                let _ = stop.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(WINDOWS_SERVICE, handler) else {
        return;
    };
    let accept = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
    let _ = handle.set_service_status(status(ServiceState::Running, accept, 0));
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map(|runtime| {
            runtime.block_on(async {
                let network = crate::windows_tun::open(policy)?;
                let zapret = crate::windows_zapret::open(policy)?;
                let services = bydlo_helper::zapret::WithZapret::new(network, zapret);
                tokio::select! {
                    result = server::serve(owner, policy, services) => result,
                    _ = stopped => {
                        // Dropping the runtime ends every session before Stopped is reported.
                        let accept = ServiceControlAccept::empty();
                        let _ = handle.set_service_status(status(ServiceState::StopPending, accept, 0));
                        Ok(())
                    }
                }
            })
        });
    let code = match result {
        Ok(Ok(())) => 0,
        _ => 1,
    };
    let _ = handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        code,
    ));
}

//! Register the helper as a system service. Runs elevated, only as an explicit user action
//! confirmed by the OS, and only after the safety policy allowed it.
use crate::owner::Owner;
use std::{io, path::Path};

#[cfg(any(target_os = "macos", test))]
const LAUNCHD_LABEL: &str = "org.bydlo.helper";

/// Unix service definitions: an absolute path without quoting or expansion characters.
#[cfg(any(unix, test))]
fn command_text(exe: &Path) -> io::Result<&str> {
    let text = exe.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let unsafe_char = |c: char| c.is_control() || matches!(c, '"' | '\\' | '%' | '$' | '\'');
    if !text.starts_with('/') || text.chars().any(unsafe_char) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(text)
}

/// Shared with the NixOS module, so both services have the same limits (#910).
#[cfg(any(all(unix, not(target_os = "macos")), test))]
const SERVICE: &str = include_str!("service.conf");

/// systemd unit of the helper. `KillMode=control-group` ends an engine child together with
/// a crashed helper, so the journal never has to signal a stored PID.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn systemd_unit(exe: &Path, owner: &Owner) -> io::Result<String> {
    Ok(format!(
        "[Unit]\nDescription=BYDLO privileged helper\n\n\
         [Service]\nExecStart=\"{}\" serve --owner {}\n{SERVICE}\n\
         [Install]\nWantedBy=multi-user.target\n",
        command_text(exe)?,
        owner.as_str()
    ))
}

/// launchd daemon definition of the helper.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn launchd_plist(exe: &Path, owner: &Owner) -> io::Result<String> {
    let arguments: String = [command_text(exe)?, "serve", "--owner", owner.as_str()]
        .iter()
        .map(|arg| {
            let arg = arg
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            format!("\t\t<string>{arg}</string>\n")
        })
        .collect();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \t<key>Label</key>\n\t<string>{LAUNCHD_LABEL}</string>\n\
         \t<key>ProgramArguments</key>\n\t<array>\n{arguments}\t</array>\n\
         \t<key>RunAtLoad</key>\n\t<true/>\n\
         \t<key>KeepAlive</key>\n\t<true/>\n\
         </dict>\n</plist>\n"
    ))
}

/// One path element of a root service binary. Everything must be owned by root and not
/// writable by group or others. The one exception is a root-owned parent directory with the
/// sticky bit, such as `/nix/store` (`1775 root:nixbld`): there nobody but root can rename or
/// remove the root-owned entry below it, and that entry is checked by the same rule.
#[cfg(any(unix, test))]
pub(super) fn root_controlled(uid: u32, mode: u32, symlink: bool, parent: bool) -> bool {
    const SHARED_WRITE: u32 = 0o022;
    const STICKY: u32 = 0o1000;
    !symlink && uid == 0 && (mode & SHARED_WRITE == 0 || (parent && mode & STICKY != 0))
}

/// A root service must not run a binary that an ordinary user can replace: the file and
/// every parent directory must be controlled by root (see [`root_controlled`]).
#[cfg(unix)]
pub(crate) fn ensure_root_owned(exe: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for path in exe.ancestors() {
        let meta = std::fs::symlink_metadata(path)?;
        let parent = path != exe && meta.is_dir();
        if !root_controlled(
            meta.uid(),
            meta.mode(),
            meta.file_type().is_symlink(),
            parent,
        ) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "helper binary and its directories must be root-owned and not writable by others",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let status = std::process::Command::new(program).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} failed")))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
const UNIT_PATH: &str = "/etc/systemd/system/bydlo-helper.service";

/// Exists exactly when systemd is the running init system (`sd_booted()`).
#[cfg(all(unix, not(target_os = "macos")))]
const SYSTEMD_RUNTIME: &str = "/run/systemd/system";

/// Only Proxy mode works without the helper.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn no_systemd_message(russian: bool) -> &'static str {
    if russian {
        "systemd не запущен. Служба helper устанавливается только в системах с systemd. \
         Без helper работает режим «Прокси», режим «Всё устройство» недоступен."
    } else {
        "systemd is not running. The helper service installs only on systemd systems. \
         Without the helper, Proxy mode works and device mode is unavailable."
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn ensure_systemd() -> io::Result<()> {
    if Path::new(SYSTEMD_RUNTIME).is_dir() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        no_systemd_message(crate::locale::russian()),
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn install(exe: &Path, owner: &Owner) -> io::Result<()> {
    ensure_systemd()?;
    ensure_root_owned(exe)?;
    std::fs::write(UNIT_PATH, systemd_unit(exe, owner)?)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "--now", "bydlo-helper.service"])
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn uninstall() -> io::Result<()> {
    let _ = run("systemctl", &["disable", "--now", "bydlo-helper.service"]);
    remove_if_present(Path::new(UNIT_PATH))?;
    remove_if_present(Path::new(bydlo_ipc::UNIX_SOCKET))?;
    run("systemctl", &["daemon-reload"])
}

#[cfg(target_os = "macos")]
const PLIST_PATH: &str = "/Library/LaunchDaemons/org.bydlo.helper.plist";

#[cfg(target_os = "macos")]
pub(crate) fn install(exe: &Path, owner: &Owner) -> io::Result<()> {
    ensure_root_owned(exe)?;
    std::fs::write(PLIST_PATH, launchd_plist(exe, owner)?)?;
    run("launchctl", &["bootstrap", "system", PLIST_PATH])
}

#[cfg(target_os = "macos")]
pub(crate) fn uninstall(policy: bydlo_runtime::safety::SafetyPolicy) -> io::Result<()> {
    let _ = run(
        "launchctl",
        &["bootout", &format!("system/{LAUNCHD_LABEL}")],
    );
    crate::mac_proxy::recover_after_bootout(policy)?;
    remove_if_present(Path::new(PLIST_PATH))?;
    remove_if_present(Path::new(bydlo_ipc::UNIX_SOCKET))
}

#[cfg(unix)]
fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The helper must be installed under Program Files, which ordinary users cannot modify.
#[cfg(windows)]
pub(crate) fn ensure_protected_location(exe: &Path, program_files: &Path) -> io::Result<()> {
    let lower = |p: &Path| p.to_string_lossy().to_lowercase();
    let exe = lower(exe);
    let root = lower(program_files);
    let root = root.trim_end_matches('\\');
    if root.is_empty() || !exe.starts_with(&format!("{root}\\")) || exe.contains("..") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the helper must be installed under Program Files",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn crash_recovery() -> windows_service::service::ServiceFailureActions {
    use std::time::Duration;
    use windows_service::service::{
        ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
    };
    // SCM repeats the last action. Stop after two restarts to avoid a crash loop.
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
            ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::ZERO,
            },
        ]),
    }
}

#[cfg(windows)]
pub(crate) fn install(exe: &Path, owner: &Owner) -> io::Result<()> {
    use std::ffi::OsString;
    use windows_service::{
        service::{ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let program_files = std::env::var_os("ProgramFiles").ok_or(io::ErrorKind::NotFound)?;
    ensure_protected_location(exe, Path::new(&program_files))?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(io::Error::other)?;
    let info = ServiceInfo {
        name: OsString::from(bydlo_ipc::WINDOWS_SERVICE),
        display_name: OsString::from("BYDLO Helper"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_owned(),
        launch_arguments: ["serve", "--owner", owner.as_str()]
            .map(OsString::from)
            .to_vec(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(
            &info,
            ServiceAccess::START | ServiceAccess::CHANGE_CONFIG | ServiceAccess::DELETE,
        )
        .map_err(io::Error::other)?;
    // Only configure the service just created by this installation.
    if let Err(error) = service.update_failure_actions(crash_recovery()) {
        service.delete().map_err(io::Error::other)?;
        return Err(io::Error::other(error));
    }
    service.start::<&str>(&[]).map_err(io::Error::other)
}

#[cfg(windows)]
pub(crate) fn uninstall() -> io::Result<()> {
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let Ok(service) = manager.open_service(
        bydlo_ipc::WINDOWS_SERVICE,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) else {
        return Ok(());
    };
    if service
        .query_status()
        .is_ok_and(|status| status.current_state != ServiceState::Stopped)
    {
        let _ = service.stop();
    }
    service.delete().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Owner {
        Owner::uid("1000").unwrap()
    }

    #[test]
    fn systemd_unit_runs_the_installed_binary_for_one_owner() {
        let unit = systemd_unit(Path::new("/opt/bydlo/bydlo-helper"), &owner()).unwrap();
        assert!(unit.contains("\nExecStart=\"/opt/bydlo/bydlo-helper\" serve --owner 1000\n"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("\nKillMode=control-group\n"));
        assert!(unit.contains("\nStateDirectory=bydlo-helper\n"));
    }

    #[test]
    fn the_service_is_restricted_and_readable_by_the_nixos_module() {
        let mut keys = std::collections::BTreeSet::new();
        for line in SERVICE.lines().filter(|line| !line.starts_with('#')) {
            let (key, value) = line.split_once('=').unwrap();
            assert!(key.bytes().all(|b| b.is_ascii_alphabetic()), "{line}");
            assert!(!value.is_empty() && value.trim() == value, "{line}");
            assert!(keys.insert(key), "{key} twice");
        }
        for key in [
            "NoNewPrivileges",
            "ProtectHome",
            "ProtectSystem",
            "PrivateTmp",
            "ProtectKernelModules",
            "RestrictAddressFamilies",
            "CapabilityBoundingSet",
        ] {
            assert!(keys.contains(key), "{key}");
        }
    }

    #[test]
    fn launchd_plist_keeps_the_helper_alive() {
        let plist = launchd_plist(Path::new("/Applications/BYDLO & Co/helper"), &owner()).unwrap();
        assert!(plist.contains("<string>org.bydlo.helper</string>"));
        assert!(plist.contains("<string>/Applications/BYDLO &amp; Co/helper</string>"));
        assert!(plist.contains("<string>--owner</string>\n\t\t<string>1000</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn missing_systemd_is_explained_in_the_user_language() {
        let russian = no_systemd_message(true);
        assert!(russian.contains("systemd") && russian.contains("«Прокси»"));
        let english = no_systemd_message(false);
        assert!(english.contains("systemd is not running") && english.contains("Proxy mode"));
    }

    #[test]
    fn suspicious_binary_paths_are_refused() {
        for bad in [
            "relative/helper",
            "/opt/a\"b",
            "/opt/$HOME",
            "/opt/a\nb",
            "/opt/%h",
        ] {
            assert!(systemd_unit(Path::new(bad), &owner()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_root_controlled_paths_are_trusted() {
        // /usr/bin, a Nix store path and /nix/store itself.
        assert!(root_controlled(0, 0o40755, false, true));
        assert!(root_controlled(0, 0o40555, false, true));
        assert!(root_controlled(0, 0o41775, false, true));
        assert!(root_controlled(0, 0o100555, false, false));
        // The binary itself never gets the sticky exception.
        assert!(!root_controlled(0, 0o101775, false, false));
        // Shared-writable without the sticky bit, foreign owner, links.
        assert!(!root_controlled(0, 0o40775, false, true));
        assert!(!root_controlled(0, 0o40777, false, true));
        assert!(!root_controlled(1000, 0o41775, false, true));
        assert!(!root_controlled(1000, 0o40755, false, true));
        assert!(!root_controlled(0, 0o120777, true, true));
    }

    #[cfg(unix)]
    #[test]
    fn user_owned_binaries_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("bydlo-helper");
        std::fs::write(&exe, b"").unwrap();
        assert_eq!(
            ensure_root_owned(&exe).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(windows)]
    #[test]
    fn service_crashes_have_bounded_retries_without_commands_or_reboots() {
        use windows_service::service::ServiceActionType::{None, Restart};
        let recovery = crash_recovery();
        assert!(recovery.command.is_none() && recovery.reboot_msg.is_none());
        let actions = recovery.actions.unwrap();
        assert_eq!(
            actions.iter().map(|a| a.action_type).collect::<Vec<_>>(),
            [Restart, Restart, None]
        );
        assert!(!actions[0].delay.is_zero() && actions[0].delay < actions[1].delay);
    }

    #[cfg(windows)]
    #[test]
    fn only_program_files_is_a_protected_location() {
        let root = Path::new(r"C:\Program Files");
        assert!(
            ensure_protected_location(Path::new(r"C:\Program Files\BYDLO\h.exe"), root).is_ok()
        );
        assert!(
            ensure_protected_location(Path::new(r"c:\program files\BYDLO\h.exe"), root).is_ok()
        );
        for bad in [
            r"C:\Users\a\BYDLO\h.exe",
            r"C:\Program Files Evil\h.exe",
            r"C:\Program Files\..\Users\h.exe",
        ] {
            assert!(
                ensure_protected_location(Path::new(bad), root).is_err(),
                "{bad}"
            );
        }
    }
}

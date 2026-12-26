//! BYDLO privileged helper (ADR-0004).
//!
//! ```text
//! bydlo-helper serve --owner <UID|SID>     run as the system service
//! bydlo-helper install --owner <UID|SID>   register the service (elevated)
//! bydlo-helper uninstall [--purge]         remove the service (elevated). On Windows `--purge`
//!                                          also removes its state after a complete rollback
//! ```
//!
//! The safety policy is checked before anything else, so the helper never acts in a
//! development or Mock session. Unsupported platforms refuse changes.

#[cfg(target_os = "linux")]
mod linux_host;
#[cfg(windows)]
mod windows_awg;
#[cfg(windows)]
mod windows_dns;
#[cfg(windows)]
mod windows_openvpn;
#[cfg(windows)]
mod windows_process;
#[cfg(windows)]
mod windows_state;
#[cfg(windows)]
mod windows_tun;
#[cfg(windows)]
mod windows_zapret;
use bydlo_helper::dispatch;
mod install;
#[cfg(any(unix, test))]
mod locale;
#[cfg(any(target_os = "macos", test))]
mod mac_proxy;
#[cfg(any(target_os = "macos", test))]
mod mac_tun;
mod owner;
mod server;
#[cfg(windows)]
mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_zapret_host;

use anyhow::{Context, Result, bail};
use bydlo_runtime::safety::{GuardedAction, SafetyPolicy};
use owner::Owner;
use std::process::ExitCode;

enum Command {
    Serve(Owner),
    Install(Owner),
    Uninstall { purge: bool },
}

fn parse(args: &[String]) -> Result<Command> {
    let owner = |rest: &[String]| -> Result<Owner> {
        match rest {
            [flag, value] if flag == "--owner" => {
                Owner::parse(value).map_err(|e| anyhow::anyhow!("{e}"))
            }
            _ => bail!("expected --owner <UID|SID>"),
        }
    };
    let args: Vec<String> = args
        .iter()
        .filter(|arg| *arg != bydlo_runtime::safety::MOCK_FLAG)
        .cloned()
        .collect();
    match args.split_first() {
        Some((command, rest)) if command == "serve" => Ok(Command::Serve(owner(rest)?)),
        Some((command, rest)) if command == "install" => Ok(Command::Install(owner(rest)?)),
        Some((command, [])) if command == "uninstall" => Ok(Command::Uninstall { purge: false }),
        Some((command, [flag])) if cfg!(windows) && command == "uninstall" && flag == "--purge" => {
            Ok(Command::Uninstall { purge: true })
        }
        _ => bail!("usage: bydlo-helper serve|install --owner <UID|SID> | uninstall"),
    }
}

fn execute(command: Command, policy: SafetyPolicy) -> Result<()> {
    match command {
        Command::Serve(owner) => serve(owner, policy),
        Command::Install(owner) => {
            refuse_on_nixos()?;
            let exe = std::env::current_exe().context("cannot locate the helper binary")?;
            install::install(&exe, &owner).context("cannot install the helper service")
        }
        #[cfg_attr(not(windows), allow(unused_variables))]
        Command::Uninstall { purge } => {
            refuse_on_nixos()?;
            install::uninstall(
                #[cfg(target_os = "macos")]
                policy,
                #[cfg(windows)]
                purge,
            )
            .context("cannot remove the helper service")
        }
    }
}

/// NixOS builds `/etc` from its configuration, so the module declares the service and
/// self-installation would fail on a read-only `/etc/systemd/system`.
#[cfg(any(target_os = "linux", test))]
fn nixos_message(russian: bool) -> &'static str {
    if russian {
        "На NixOS helper устанавливает модуль NixOS: включите programs.bydlo.helper.enable \
         и programs.bydlo.helper.owner, затем выполните nixos-rebuild switch (docs/NIXOS.md)."
    } else {
        "On NixOS the NixOS module installs the helper: set programs.bydlo.helper.enable \
         and programs.bydlo.helper.owner, then run nixos-rebuild switch (docs/NIXOS.md)."
    }
}

#[cfg(target_os = "linux")]
fn refuse_on_nixos() -> Result<()> {
    // Present on every NixOS system, created by its activation script.
    if !std::path::Path::new("/etc/NIXOS").exists() {
        return Ok(());
    }
    bail!(nixos_message(crate::locale::russian()))
}

#[cfg(not(target_os = "linux"))]
fn refuse_on_nixos() -> Result<()> {
    Ok(())
}

/// systemd and launchd stop the service with SIGTERM. End the sessions and roll their changes
/// back now instead of leaving that to the journal at the next start.
#[cfg(unix)]
async fn until_stopped(server: impl Future<Output = std::io::Result<()>>) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = server => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(target_os = "linux")]
fn serve(owner: Owner, policy: SafetyPolicy) -> Result<()> {
    let network = linux_host::open(policy).context("cannot open the helper journal")?;
    // `open` verified the root-owned helper directory and created the state directory.
    let exe = std::env::current_exe().context("cannot locate the helper binary")?;
    let dir = exe.parent().context("helper binary has no directory")?;
    let zapret = unix_zapret_host::open(policy, dir.to_owned(), linux_host::STATE_DIR.into());
    let services = bydlo_helper::zapret::WithZapret::new(network, zapret);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(until_stopped(server::serve(owner, policy, services)))
        .context("helper server stopped")
}

#[cfg(all(unix, not(target_os = "linux")))]
fn serve(owner: Owner, policy: SafetyPolicy) -> Result<()> {
    #[cfg(target_os = "macos")]
    let services = mac_proxy::open(policy)?;
    #[cfg(not(target_os = "macos"))]
    let services = dispatch::Unavailable;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(until_stopped(server::serve(owner, policy, services)))
        .context("helper server stopped")
}

#[cfg(windows)]
fn serve(owner: Owner, policy: SafetyPolicy) -> Result<()> {
    service::run(owner, policy)
}

fn main() -> ExitCode {
    let policy = SafetyPolicy::from_process();
    if let Err(err) = policy.ensure_allowed(GuardedAction::PrivilegedOperation) {
        eprintln!("bydlo-helper: {err}");
        return ExitCode::from(2);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args).and_then(|command| execute(command, policy)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("bydlo-helper: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn nixos_points_to_the_module_option() {
        let russian = nixos_message(true);
        assert!(russian.contains("programs.bydlo.helper.enable") && russian.contains("модуль"));
        let english = nixos_message(false);
        assert!(
            english.contains("programs.bydlo.helper.enable") && english.contains("NixOS module")
        );
    }

    #[cfg(unix)]
    const OWNER: &str = "1000";
    #[cfg(windows)]
    const OWNER: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn only_known_commands_are_accepted() {
        assert!(matches!(
            parse(&args(&format!("serve --owner {OWNER}"))),
            Ok(Command::Serve(_))
        ));
        assert!(matches!(
            parse(&args(&format!("install --owner {OWNER}"))),
            Ok(Command::Install(_))
        ));
        assert!(matches!(
            parse(&args("uninstall")),
            Ok(Command::Uninstall { purge: false })
        ));
        assert_eq!(parse(&args("uninstall --purge")).is_ok(), cfg!(windows));
        for bad in [
            "",
            "serve",
            "serve --owner",
            "serve --owner 0",
            "run /bin/sh",
            "uninstall now",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }
}

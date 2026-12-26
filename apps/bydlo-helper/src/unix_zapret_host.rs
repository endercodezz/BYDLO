//! Real system calls of the DPI bypass on Linux and macOS: the verified package, the `nfqws2`
//! or `tpws` child and the `nft` or `pfctl` program. Each call checks the process safety policy
//! again, so a development shell with `BYDLO_SAFE_DEV=1` cannot change anything.
use bydlo_helper::unix_zapret::{Os, UnixZapret};
use bydlo_runtime::{
    components::{Id, Package},
    safety::{GuardedAction, SafetyPolicy, ensure_process_allows},
    zapret::{Plan, Platform, Session},
};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

/// Both programs exit at once on a bad option, a missing file or a busy queue or port.
const READY: Duration = Duration::from_millis(1500);
#[cfg(target_os = "linux")]
const COMPONENT: Id = Id::Zapret2;
#[cfg(target_os = "macos")]
const COMPONENT: Id = Id::Tpws;
/// Fixed nftables CLI locations. PATH is never searched. The last one is the NixOS system
/// profile; it resolves into the root-controlled Nix store.
#[cfg(target_os = "linux")]
const NFT: [&str; 4] = [
    "/usr/sbin/nft",
    "/sbin/nft",
    "/usr/bin/nft",
    "/run/current-system/sw/bin/nft",
];

/// `dir` holds the offline component bundle next to the helper; `state` is the
/// root-only helper state directory, already checked.
pub(super) fn open(
    policy: SafetyPolicy,
    dir: PathBuf,
    state: PathBuf,
) -> Session<UnixZapret<Host>> {
    let host = Host {
        dir,
        child: Mutex::new(None),
    };
    Session::new(UnixZapret::new(host, state, policy), policy)
}

pub(super) struct Host {
    dir: PathBuf,
    child: Mutex<Option<Child>>,
}

/// The first existing candidate, resolved through merged-/usr links, must be
/// root-owned and not writable by others along its whole path.
#[cfg(target_os = "linux")]
fn nft_binary() -> io::Result<PathBuf> {
    for candidate in NFT {
        let Ok(path) = Path::new(candidate).canonicalize() else {
            continue;
        };
        crate::install::ensure_root_owned(&path)?;
        return Ok(path);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "nftables (nft) is required for Zapret",
    ))
}

fn wait(child: &mut Child, limit: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

impl Os for Host {
    #[cfg(target_os = "linux")]
    const PLATFORM: Platform = Platform::Linux;
    #[cfg(target_os = "macos")]
    const PLATFORM: Platform = Platform::MacOs;

    fn stage(&mut self, dir: &Path, plan: &Plan) -> io::Result<PathBuf> {
        let zapret = Package::current(COMPONENT).map_err(io::Error::other)?;
        zapret
            .install_offline(dir, &self.dir)
            .map_err(io::Error::other)?;
        let cwd = zapret.root(dir).map_err(io::Error::other)?;
        for (name, text) in plan.lists() {
            // List names are plain file names checked against the presets.
            if name.contains('/') || name.starts_with('.') {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            fs::write(cwd.join(name), text)?;
        }
        for name in plan.resources() {
            if !cwd.join(&name).is_file() {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        Ok(cwd)
    }

    fn spawn(&mut self, cwd: &Path, executable: &str, args: &[String]) -> io::Result<()> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let mut slot = self.child.lock().map_err(|_| io::ErrorKind::Other)?;
        if slot.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let child = slot.insert(
            Command::new(cwd.join(executable))
                .args(args)
                .current_dir(cwd)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        if wait(child, READY).is_ok() {
            *slot = None;
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn alive(&self) -> bool {
        self.child
            .lock()
            .ok()
            .and_then(|mut slot| {
                slot.as_mut()
                    .map(|child| matches!(child.try_wait(), Ok(None)))
            })
            .unwrap_or(false)
    }

    fn stop(&mut self) -> io::Result<()> {
        let mut slot = self.child.lock().map_err(|_| io::ErrorKind::Other)?;
        let Some(child) = slot.as_mut() else {
            return Ok(());
        };
        if child.try_wait()?.is_none() {
            child.kill()?;
        }
        wait(child, Duration::from_secs(3))?;
        *slot = None;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn install_rules(&mut self, _: &Path, rules: &str) -> io::Result<()> {
        firewall(&nft_binary()?, &["-f", "-"], rules).map(drop)
    }

    #[cfg(target_os = "linux")]
    fn remove_rules(&mut self, _: &Path) -> io::Result<()> {
        let rules = bydlo_runtime::zapret::NFT_REMOVE;
        firewall(&nft_binary()?, &["-f", "-"], rules).map(drop)
    }

    #[cfg(target_os = "macos")]
    fn install_rules(&mut self, dir: &Path, rules: &str) -> io::Result<()> {
        bydlo_helper::mac_pf::Pf(pfctl).install(dir, rules)
    }

    #[cfg(target_os = "macos")]
    fn remove_rules(&mut self, dir: &Path) -> io::Result<()> {
        bydlo_helper::mac_pf::Pf(pfctl).remove(dir)
    }
}

/// Part of the sealed system volume.
#[cfg(target_os = "macos")]
fn pfctl(args: &[&str], input: &str) -> io::Result<String> {
    firewall(Path::new("/sbin/pfctl"), args, input)
}

/// Run a firewall program with `input` and return what it printed.
fn firewall(program: &Path, args: &[&str], input: &str) -> io::Result<String> {
    ensure_process_allows(GuardedAction::PrivilegedOperation)?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // A program that needs no input can exit before it is written.
    let written = match child.stdin.take() {
        Some(mut stdin) if !input.is_empty() => stdin.write_all(input.as_bytes()),
        _ => Ok(()),
    };
    // The answers are short and fit into the pipes, so the program never waits for a reader.
    let status = match wait(&mut child, Duration::from_secs(5)) {
        Ok(status) => status,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    if !status.success() {
        return Err(io::Error::other("the firewall program refused the request"));
    }
    written?;
    let mut answer = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_string(&mut answer)?;
    }
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_string(&mut answer)?;
    }
    Ok(answer)
}

//! Linux Zapret backend: `nfqws2` from the verified zapret2 package and the private
//! nftables table `bydlo_zapret` that queues outgoing web traffic to it.
//!
//! Every session stages its files in a fresh directory under the root-only helper state.
//! A durable marker records that directory and whether this helper may own the table, so
//! a restarted helper removes only what it created. The system calls sit behind [`Os`]:
//! this module is compiled on Windows too, so its fake-backed tests run on every CI host.
use bydlo_runtime::{
    safety::{GuardedAction, SafetyPolicy},
    zapret::{Backend, Driver, NFT_REMOVE, Nft, Plan, Platform},
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const MARKER: &str = "zapret.json";

/// Real system calls, implemented by the Linux helper binary.
pub trait Os {
    /// Install the verified zapret2 package into `dir`, write the plan's lists next to
    /// its `lua/` directory and return that working directory.
    fn stage(&mut self, dir: &Path, plan: &Plan) -> io::Result<PathBuf>;
    /// Start `nfqws2` from `cwd` with the reviewed arguments and wait for readiness.
    fn spawn(&mut self, cwd: &Path, executable: &str, args: &[String]) -> io::Result<()>;
    fn alive(&self) -> bool;
    /// Terminate and reap our own child. Succeeds when none is running.
    fn stop(&mut self) -> io::Result<()>;
    /// Apply one nftables script as a single transaction.
    fn nft(&mut self, script: &str) -> io::Result<()>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    dir: String,
    /// Set before the table is created and cleared only after it is gone.
    table: bool,
}

#[allow(missing_debug_implementations)]
pub struct LinuxZapret<O> {
    os: O,
    /// Checked before every change. The real [`Os`] also checks the process policy.
    policy: SafetyPolicy,
    state: PathBuf,
    staged: Option<(String, PathBuf)>,
    table: bool,
}

fn valid_name(name: &str) -> bool {
    name.strip_prefix("zapret-")
        .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Never follow a link out of the state directory.
fn remove_tree(dir: &Path) -> io::Result<()> {
    match dir.symlink_metadata() {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(dir),
        Ok(_) => Err(io::ErrorKind::PermissionDenied.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl<O: Os> LinuxZapret<O> {
    /// `state` is the root-only helper state directory.
    pub fn new(os: O, state: PathBuf, policy: SafetyPolicy) -> Self {
        Self {
            os,
            policy,
            state,
            staged: None,
            table: false,
        }
    }

    fn allow(&self, action: GuardedAction) -> io::Result<()> {
        self.policy.ensure_allowed(action).map_err(io::Error::from)
    }

    fn marker(&self) -> PathBuf {
        self.state.join(MARKER)
    }

    fn record(&self, dir: &str, table: bool) -> io::Result<()> {
        let marker = Marker {
            version: 1,
            dir: dir.to_owned(),
            table,
        };
        let bytes = serde_json::to_vec(&marker).map_err(io::Error::other)?;
        bydlo_runtime::storage::atomic(&self.marker(), &bytes).map_err(io::Error::other)
    }
}

impl<O: Os> Backend for LinuxZapret<O> {
    type Failure = io::Error;

    /// Finish a session that a crashed helper left behind. Its `nfqws2` died with the
    /// helper (the service stops the whole control group), but the table persists.
    fn recover(&mut self) -> io::Result<()> {
        let bytes = match fs::read(self.marker()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let marker: Marker = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if marker.version != 1 || !valid_name(&marker.dir) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if marker.table {
            self.allow(GuardedAction::PrivilegedOperation)?;
            self.os.nft(NFT_REMOVE)?;
        }
        remove_tree(&self.state.join(&marker.dir))?;
        fs::remove_file(self.marker())
    }

    fn platform(&self) -> Platform {
        Platform::Linux
    }

    fn alive(&self) -> bool {
        self.os.alive()
    }

    fn prepare(&mut self, plan: &Plan) -> io::Result<Driver> {
        self.allow(GuardedAction::PrivilegedOperation)?;
        if self.staged.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.recover()?;
        let name = format!(
            "zapret-{:016x}",
            getrandom::u64().map_err(io::Error::other)?
        );
        let dir = self.state.join(&name);
        fs::create_dir(&dir)?;
        // Durable before the first file lands, so a crash never orphans the directory.
        self.record(&name, false)?;
        match self.os.stage(&dir, plan) {
            Ok(cwd) => {
                self.staged = Some((name, cwd));
                Ok(Driver::NotApplicable)
            }
            Err(e) => {
                if remove_tree(&dir).is_ok() {
                    let _ = fs::remove_file(self.marker());
                }
                Err(e)
            }
        }
    }

    fn spawn(&mut self, plan: &Plan) -> io::Result<()> {
        self.allow(GuardedAction::StartEngine)?;
        let (_, cwd) = self.staged.as_ref().ok_or(io::ErrorKind::NotFound)?;
        self.os.spawn(cwd, plan.executable(), &plan.args)
    }

    fn install_table(&mut self, table: &Nft) -> io::Result<()> {
        self.allow(GuardedAction::PrivilegedOperation)?;
        let (name, _) = self.staged.as_ref().ok_or(io::ErrorKind::NotFound)?;
        let name = name.clone();
        // Written ahead: a crash right after the kernel accepted the table still
        // leaves a record that lets the next helper remove it.
        self.record(&name, true)?;
        self.table = true;
        if let Err(e) = self.os.nft(&table.create) {
            // The script is one transaction that starts with `create table`, so a
            // failure created nothing, and a pre-existing table is never adopted.
            self.table = false;
            self.record(&name, false)?;
            return Err(e);
        }
        Ok(())
    }

    fn remove_owned_table(&mut self) -> io::Result<()> {
        if !self.table {
            return Ok(());
        }
        self.allow(GuardedAction::PrivilegedOperation)?;
        self.os.nft(NFT_REMOVE)?;
        self.table = false;
        if let Some((name, _)) = &self.staged {
            self.record(name, false)?;
        }
        Ok(())
    }

    fn stop_child(&mut self) -> io::Result<()> {
        self.os.stop()
    }

    fn unload_owned_driver(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        if self.os.alive() || self.table {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        if let Some((name, _)) = &self.staged {
            remove_tree(&self.state.join(name))?;
        }
        self.staged = None;
        match fs::remove_file(self.marker()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;

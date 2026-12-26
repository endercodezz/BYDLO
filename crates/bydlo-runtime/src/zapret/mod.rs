//! Helper-side orchestration. The helper registers one Backend per platform.
//! Only Settings may cross IPC. Plans and ownership records stay inside the helper.
/// Desktop side: start Zapret through the installed helper.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub use crate::engines::helper::ZapretSession;
use crate::safety::{GuardedAction, SafetyError, SafetyPolicy};
pub use bydlo_core::zapret::{
    Firewall, GameFilter, NFT_REMOVE, Plan, Platform, Settings, Strategy,
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    #[error(transparent)]
    Safety(#[from] SafetyError),
    #[error(transparent)]
    Config(#[from] bydlo_core::zapret::Error),
    #[error("Zapret session or rollback already active")]
    Busy,
    #[error("cannot prepare Zapret session")]
    Prepare,
    #[error("cannot start Zapret")]
    Start,
    #[error("cannot apply Zapret table")]
    Firewall,
    #[error("Zapret cleanup pending")]
    Cleanup,
}

/// Snapshot taken under the helper session lock before spawning winws2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    Absent,
    PreExisting,
    NotApplicable,
}

/// Implemented by the privileged helper only. All mutations require a durable
/// write-ahead record. Cleanup must be idempotent and verify ownership against
/// that record even on partial failure, PID reuse or external replacement.
pub trait Backend {
    type Failure;
    fn platform(&self) -> Platform;
    /// Read-only check that the owned child is still running.
    fn alive(&self) -> bool {
        true
    }
    /// Finish a session that a crashed helper left behind, before any new one. On error keep
    /// its record for a retry.
    fn recover(&mut self) -> Result<(), Self::Failure> {
        Ok(())
    }
    /// Reserve an exclusive session, verify the managed component, stage the
    /// private lists and record whether WinDivert already exists. On error
    /// leave no session. Never accept a custom executable for this operation.
    fn prepare(&mut self, plan: &Plan) -> Result<Driver, Self::Failure>;
    /// Start the managed executable directly and wait for local readiness.
    fn spawn(&mut self, plan: &Plan) -> Result<(), Self::Failure>;
    /// Atomically create the private table. Never adopt an existing table.
    fn install_table(&mut self, table: &Firewall) -> Result<(), Self::Failure>;
    fn remove_owned_table(&mut self) -> Result<(), Self::Failure>;
    /// Reap an already exited child or terminate and wait for our own child.
    fn stop_child(&mut self) -> Result<(), Self::Failure>;
    /// Skip absent, shared, pre-existing or replaced drivers.
    fn unload_owned_driver(&mut self) -> Result<(), Self::Failure>;
    /// Remove staged files and only then retire the rollback record.
    fn finish(&mut self) -> Result<(), Self::Failure>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Idle,
    Table,
    TableOnly,
    Child,
    Driver,
    Files,
}

/// Retain this object until stop succeeds. Call stop also on a child exit or
/// client disconnect. Crash recovery belongs to the helper journal (#559).
#[derive(Debug)]
pub struct Session<B> {
    backend: B,
    policy: SafetyPolicy,
    stage: Stage,
    driver: Driver,
}

impl<B: Backend> Session<B> {
    pub fn new(backend: B, policy: SafetyPolicy) -> Self {
        Self {
            backend,
            policy,
            stage: Stage::Idle,
            driver: Driver::NotApplicable,
        }
    }

    /// Call once at startup, then again after [`Error::Cleanup`].
    pub fn recover(&mut self) -> Result<(), Error> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)?;
        if self.active() {
            return Err(Error::Busy);
        }
        self.backend.recover().map_err(|_| Error::Cleanup)
    }

    /// True until a stop finished every cleanup step.
    pub fn active(&self) -> bool {
        self.stage != Stage::Idle
    }

    pub fn alive(&self) -> bool {
        self.active() && self.backend.alive()
    }

    pub fn start(&mut self, settings: &Settings) -> Result<(), Error> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)?;
        self.policy.ensure_allowed(GuardedAction::StartEngine)?;
        if self.stage != Stage::Idle {
            return Err(Error::Busy);
        }
        let plan = settings.plan(self.backend.platform())?;
        self.driver = self.backend.prepare(&plan).map_err(|_| Error::Prepare)?;
        self.stage = Stage::Child;
        if self.backend.spawn(&plan).is_err() {
            self.stop()?;
            return Err(Error::Start);
        }
        if let Some(table) = &plan.firewall {
            self.stage = Stage::Table;
            if self.backend.install_table(table).is_err() {
                self.stop()?;
                return Err(Error::Firewall);
            }
        }
        Ok(())
    }

    pub fn stop(&mut self) -> Result<(), Error> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)?;
        // Keep the failed step for a retry. Never unload before the child exits.
        loop {
            self.stage = match self.stage {
                Stage::Idle => return Ok(()),
                Stage::Table => {
                    if self.backend.remove_owned_table().is_err() {
                        // Queue rules use bypass. Stop interception even when
                        // the table has to be retried after the child exits. PF has
                        // no bypass: without tpws the redirected sites would not open.
                        if self.backend.platform() != Platform::MacOs
                            && self.backend.stop_child().is_ok()
                        {
                            self.stage = Stage::TableOnly;
                        }
                        return Err(Error::Cleanup);
                    }
                    Stage::Child
                }
                Stage::TableOnly => {
                    self.backend
                        .remove_owned_table()
                        .map_err(|_| Error::Cleanup)?;
                    Stage::Files
                }
                Stage::Child => {
                    self.backend.stop_child().map_err(|_| Error::Cleanup)?;
                    match self.backend.platform() {
                        Platform::Windows if self.driver == Driver::Absent => Stage::Driver,
                        _ => Stage::Files,
                    }
                }
                Stage::Driver => {
                    self.backend
                        .unload_owned_driver()
                        .map_err(|_| Error::Cleanup)?;
                    Stage::Files
                }
                Stage::Files => {
                    self.backend.finish().map_err(|_| Error::Cleanup)?;
                    Stage::Idle
                }
            };
        }
    }
}

#[cfg(test)]
mod tests;

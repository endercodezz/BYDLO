//! Privileged journal. The platform supplies typed targets, never paths or commands.
use crate::{dispatch::Services, failure::Output};
use bydlo_ipc::{Activity, Config, Refusal, TunEngine};
use bydlo_runtime::{
    recovery::{Backend, Lease},
    safety::{GuardedAction, SafetyPolicy},
    zapret::Settings,
};
use std::path::Path;

/// Planning is read-only. All mutations including TUN creation must pass
/// through Backend::replace so the before-image is durable before each write.
pub trait Platform: Backend {
    fn alive(&self) -> bool {
        true
    }
    /// The platform cannot point the system DNS at the tunnel.
    fn dns_unchanged(&self) -> bool {
        false
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Self::Snapshot>, Refusal>;
    fn proxy(&self, _port: std::num::NonZeroU16) -> Result<Vec<Self::Snapshot>, Refusal> {
        Err(Refusal::Unsupported)
    }
    /// Changes for a one-time driver installation. Unsupported unless a platform has one.
    fn plan_driver(_engine: TunEngine) -> Result<Vec<Self::Snapshot>, Refusal> {
        Err(Refusal::Unsupported)
    }
}

#[allow(missing_debug_implementations)]
pub struct Network<B: Platform> {
    lease: Lease<B>,
    activity: Activity,
    policy: SafetyPolicy,
}
impl<B: Platform> Network<B> {
    /// Only call with a service-owned directory, never the desktop data dir.
    pub fn open(dir: &Path, backend: B, policy: SafetyPolicy) -> Result<Self, Refusal> {
        policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Refusal::Safety)?;
        let lease = Lease::open_any(dir, backend).map_err(|error| match error {
            bydlo_runtime::recovery::Error::Active => Refusal::Busy,
            _ => Refusal::Failed,
        })?;
        let mut network = Self {
            lease,
            activity: Activity::Recovering,
            policy,
        };
        // A transient failure must leave RestoreNetwork available over IPC. A damaged
        // journal is reported there too instead of stopping the service.
        let _ = network.recover();
        Ok(network)
    }
    fn idle(&self) -> Result<(), Refusal> {
        match self.activity {
            Activity::Idle => Ok(()),
            Activity::JournalDamaged => Err(Refusal::Journal),
            _ => Err(Refusal::Busy),
        }
    }
    fn begin(&mut self, targets: Vec<B::Snapshot>, activity: Activity) -> Result<(), Refusal> {
        if targets.is_empty() {
            return Err(Refusal::InvalidConfig);
        }
        self.activity = Activity::Recovering;
        let output = Output::default();
        if let Err(error) = output.scope(|| self.lease.apply(targets)) {
            // A failed rollback is reported before the reason of the failed start.
            self.recover()?;
            return Err(match error {
                bydlo_runtime::recovery::Error::Unsupported => Refusal::Unsupported,
                _ => output.cause().map_or(Refusal::Failed, Refusal::from),
            });
        }
        self.activity = activity;
        Ok(())
    }
    fn recover(&mut self) -> Result<(), Refusal> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Refusal::Safety)?;
        if self.lease.damaged() {
            self.activity = Activity::JournalDamaged;
            return Err(Refusal::Journal);
        }
        self.activity = Activity::Recovering;
        let report = self.lease.restore().map_err(|_| Refusal::Failed)?;
        if !report.retry.is_empty() {
            return Err(Refusal::Failed);
        }
        self.activity = Activity::Idle;
        Ok(())
    }
}
impl<B: Platform> Services for Network<B> {
    fn alive(&self) -> bool {
        self.activity == Activity::Tun && self.lease.backend().alive()
    }
    fn activity(&self) -> Activity {
        self.activity
    }
    fn dns_unchanged(&self) -> bool {
        self.activity == Activity::Tun && self.lease.backend().dns_unchanged()
    }
    fn start_tun(
        &mut self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<(), Refusal> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Refusal::Safety)?;
        self.idle()?;
        let targets = self.lease.backend().plan(engine, version, config)?;
        self.begin(targets, Activity::Tun)
    }
    fn start_proxy(&mut self, port: std::num::NonZeroU16) -> Result<(), Refusal> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Refusal::Safety)?;
        self.idle()?;
        let targets = self.lease.backend().proxy(port)?;
        self.begin(targets, Activity::Proxy)
    }
    fn stop_proxy(&mut self) -> Result<(), Refusal> {
        if self.activity != Activity::Proxy {
            return Err(Refusal::NotRunning);
        }
        self.recover()
    }
    fn stop_tun(&mut self) -> Result<(), Refusal> {
        if self.activity != Activity::Tun {
            return Err(Refusal::NotRunning);
        }
        self.recover()
    }
    fn install_driver(&mut self, engine: TunEngine) -> Result<(), Refusal> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Refusal::Safety)?;
        self.idle()?;
        let targets = B::plan_driver(engine)?;
        self.activity = Activity::Recovering;
        // A partial installation rolls back through the journal like a session.
        if self.lease.apply(targets).is_err() {
            let _ = self.recover();
            return Err(Refusal::Failed);
        }
        // A completed installation is permanent: stop and recovery must keep it.
        if self.lease.commit().is_err() {
            let _ = self.recover();
            return Err(Refusal::Failed);
        }
        self.activity = Activity::Idle;
        Ok(())
    }
    fn restore_network(&mut self) -> Result<(), Refusal> {
        if matches!(self.activity, Activity::Tun | Activity::Proxy) {
            return Err(Refusal::Busy);
        }
        self.recover()
    }
    fn archive_journal(&mut self) -> Result<(), Refusal> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Refusal::Safety)?;
        if self.activity != Activity::JournalDamaged {
            return Err(Refusal::NotRunning);
        }
        self.lease.archive_damaged().map_err(|_| Refusal::Failed)?;
        self.recover()
    }
    fn start_zapret(&mut self, _: &Settings) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
    fn stop_zapret(&mut self) -> Result<(), Refusal> {
        Err(Refusal::NotRunning)
    }
}
impl<B: Platform> Drop for Network<B> {
    fn drop(&mut self) {
        if matches!(self.activity, Activity::Tun | Activity::Proxy) {
            let _ = self.recover();
        }
    }
}

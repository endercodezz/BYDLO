//! Privileged journal. The platform supplies typed targets, never paths or commands.
use crate::{dispatch::Services, failure::Output};
use bydlo_ipc::{Activity, Config, Refusal, TunEngine};
use bydlo_runtime::{
    recovery::{Backend, Lease},
    safety::{GuardedAction, SafetyPolicy},
    zapret::Settings,
};
use std::{
    collections::VecDeque,
    path::Path,
    time::{Duration, Instant},
};

/// Planning is read-only. All mutations including TUN creation must pass
/// through Backend::replace so the before-image is durable before each write.
pub trait Platform: Backend {
    fn alive(&self) -> bool {
        true
    }
    /// Something changed the network since the last call. Only a hint for a full check.
    fn disturbed(&self) -> bool {
        false
    }
    /// The platform cannot point the system DNS at the tunnel or keep it there.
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
    /// When settings of this session were put back.
    repairs: VecDeque<Instant>,
    ended: Option<Refusal>,
}
/// Two programs that undo each other's settings would never stop. The session ends instead
/// when it needs more repairs than this within the period.
const REPAIRS: usize = 3;
const REPAIR_PERIOD: Duration = Duration::from_secs(60);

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
            repairs: VecDeque::new(),
            ended: None,
        };
        // A transient failure must leave RestoreNetwork available over IPC. A damaged
        // journal is reported there too instead of stopping the service.
        let _ = network.recover();
        // The lease is held, so no other service uses these directories.
        crate::files::sweep(dir);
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
        self.repairs.clear();
        self.ended = None;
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
    /// Check the applied settings after a change in the system and put them back (#939).
    fn keep(&mut self) -> bool {
        if self
            .policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .is_err()
        {
            return false;
        }
        let kept = match self.lease.reapply() {
            Ok(0) => return true,
            Ok(_) => {
                let now = Instant::now();
                self.repairs
                    .retain(|time| now.duration_since(*time) < REPAIR_PERIOD);
                self.repairs.push_back(now);
                self.repairs.len() <= REPAIRS
            }
            Err(_) => false,
        };
        // Neither names nor addresses.
        eprintln!(
            "bydlo-helper: another program changed the network: {}",
            if kept { "restored" } else { "session ended" }
        );
        if !kept {
            self.ended = Some(Refusal::NetworkConflict);
        }
        kept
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
    fn alive(&mut self) -> bool {
        self.activity == Activity::Tun
            && self.lease.backend().alive()
            && (!self.lease.backend().disturbed() || self.keep())
    }
    fn ended(&mut self) -> Option<Refusal> {
        self.ended.take()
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

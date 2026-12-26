use crate::mac_tun::Mac;
#[cfg(test)]
use bydlo_helper::network::Platform;
use bydlo_ipc::Refusal;
#[cfg(test)]
use bydlo_runtime::recovery::mac_proxy::Store;
use std::io;
#[cfg(test)]
use std::num::NonZeroU16;
#[cfg(target_os = "macos")]
pub(crate) const STATE_DIR: &str = "/private/var/db/bydlo-helper";

/// launchctl can terminate the daemon without running its destructors. Wait
/// for its exclusive lock and replay the same journal before removing the plist.
#[cfg(target_os = "macos")]
pub(crate) fn recover_after_bootout(policy: bydlo_runtime::safety::SafetyPolicy) -> io::Result<()> {
    use bydlo_helper::dispatch::Services;
    if !std::path::Path::new(STATE_DIR).try_exists()? {
        return Ok(());
    }
    wait_for_recovery(
        || {
            open(policy)
                .map(|service| service.activity())
                .map_err(|error| error.downcast::<Refusal>().unwrap_or(Refusal::Failed))
        },
        std::thread::sleep,
    )
}

fn wait_for_recovery(
    mut reopen: impl FnMut() -> Result<bydlo_ipc::Activity, Refusal>,
    mut sleep: impl FnMut(std::time::Duration),
) -> io::Result<()> {
    for attempt in 0..=250 {
        match reopen() {
            Ok(bydlo_ipc::Activity::Idle) => return Ok(()),
            Err(Refusal::Busy) if attempt < 250 => sleep(std::time::Duration::from_millis(100)),
            _ => break,
        }
    }
    Err(io::Error::other(if crate::locale::russian() {
        "Не удалось восстановить настройки сети. Повторите bydlo-helper uninstall или перезагрузите Mac."
    } else {
        "Could not restore network settings. Retry bydlo-helper uninstall or restart your Mac."
    }))
}

#[cfg(target_os = "macos")]
pub(crate) fn open(
    policy: bydlo_runtime::safety::SafetyPolicy,
) -> anyhow::Result<impl bydlo_helper::dispatch::Services + Send> {
    use anyhow::Context;
    use bydlo_runtime::safety::GuardedAction;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt},
        path::Path,
    };
    policy.ensure_allowed(GuardedAction::PrivilegedOperation)?;
    let dir = Path::new(STATE_DIR);
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        anyhow::bail!("unsafe helper state directory");
    }
    let network = bydlo_helper::network::Network::open(
        dir,
        Mac(
            bydlo_runtime::recovery::mac_proxy::System,
            crate::mac_tun::Darwin::default(),
        ),
        policy,
    )?;
    // Only under the lock of `network`: this finishes a session that a crash left behind.
    let exe = std::env::current_exe()?;
    let bundle = exe.parent().context("helper binary has no directory")?;
    let tpws = crate::unix_zapret_host::open(policy, bundle.to_owned(), dir.to_owned());
    Ok(bydlo_helper::zapret::WithZapret::new(network, tpws))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bydlo_helper::{
        dispatch::{Connection, Services},
        network::Network,
    };
    use bydlo_ipc::{Activity, PROTOCOL_VERSION, Request, Response};
    use bydlo_runtime::recovery::mac_proxy::{Protocol, Settings};
    use bydlo_runtime::safety::SafetyPolicy;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone, Default)]
    struct Fake {
        values: Rc<RefCell<[Settings; 2]>>,
        fail_https: bool,
        unsupported: bool,
    }

    impl Store for Fake {
        fn primary(&self) -> io::Result<String> {
            Ok("wifi-1".into())
        }
        fn read(&self, service: &str, protocol: Protocol) -> io::Result<Settings> {
            if self.unsupported {
                return Err(io::ErrorKind::Unsupported.into());
            }
            assert_eq!(service, "wifi-1");
            Ok(self.values.borrow()[protocol as usize].clone())
        }
        fn replace(
            &mut self,
            service: &str,
            protocol: Protocol,
            expected: &Settings,
            desired: &Settings,
        ) -> io::Result<bool> {
            if self.read(service, protocol)? != *expected {
                return Ok(false);
            }
            if self.fail_https && protocol == Protocol::Https {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.values.borrow_mut()[protocol as usize] = desired.clone();
            Ok(true)
        }
    }

    fn policy() -> SafetyPolicy {
        SafetyPolicy::from_sources(|_| None, std::iter::empty::<std::ffi::OsString>())
    }

    #[test]
    fn bootout_waits_for_the_lock_and_requires_idle() {
        let mut elapsed = std::time::Duration::ZERO;
        let mut states = [Err(Refusal::Busy), Ok(Activity::Idle)].into_iter();
        wait_for_recovery(|| states.next().unwrap(), |delay| elapsed += delay).unwrap();
        assert_eq!(elapsed, std::time::Duration::from_millis(100));
        assert!(wait_for_recovery(|| Ok(Activity::Recovering), |_| panic!()).is_err());
        let mut timeout = std::time::Duration::ZERO;
        assert!(wait_for_recovery(|| Err(Refusal::Busy), |delay| timeout += delay).is_err());
        assert_eq!(timeout, std::time::Duration::from_secs(25));
    }

    #[test]
    fn incompatible_proxy_settings_are_reported_without_changes() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake {
            unsupported: true,
            ..Fake::default()
        };
        let mut network = Network::open(
            dir.path(),
            Mac(fake.clone(), crate::mac_tun::tests::FakeDriver::default()),
            policy(),
        )
        .unwrap();
        assert_eq!(
            network.start_proxy(NonZeroU16::MIN),
            Err(Refusal::Unsupported)
        );
        assert_eq!(network.activity(), Activity::Idle);
        assert!(
            fake.values
                .borrow()
                .iter()
                .all(|v| v == &Settings::default())
        );
    }

    #[test]
    fn only_owner_disconnect_restores_and_preserves_newer_edits() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::default();
        let old = Settings {
            missing_dictionary: false,
            enabled: Some(0),
            host: Some("old.lan".into()),
            port: Some(8080),
        };
        fake.values.borrow_mut()[1] = old.clone();
        let mut network = Network::open(
            dir.path(),
            Mac(fake.clone(), crate::mac_tun::tests::FakeDriver::default()),
            policy(),
        )
        .unwrap();
        let mut owner = Connection::default();
        let mut other = Connection::default();
        for client in [&mut owner, &mut other] {
            client.handle(
                &policy(),
                &mut network,
                &Request::Hello {
                    protocol: PROTOCOL_VERSION,
                },
            );
        }
        let start = Request::StartProxy {
            port: NonZeroU16::new(2080).unwrap(),
        };
        assert_eq!(
            owner.handle(&policy(), &mut network, &start).0,
            Response::Done
        );
        for value in fake.values.borrow().iter() {
            assert_eq!(value.host.as_deref(), Some("127.0.0.1"));
            assert_eq!(value.port, Some(2080));
            assert_eq!(value.enabled, Some(1));
        }
        assert_eq!(network.restore_network(), Err(Refusal::Busy));
        assert_eq!(
            other
                .handle(&policy(), &mut network, &Request::StopProxy {})
                .0,
            Response::Refused {
                reason: Refusal::NotRunning
            }
        );
        other.disconnect(&mut network);
        assert_eq!(network.activity(), Activity::Proxy);
        fake.values.borrow_mut()[0].host = Some("new.lan".into());
        owner.disconnect(&mut network);
        assert_eq!(network.activity(), Activity::Idle);
        assert_eq!(fake.values.borrow()[0].host.as_deref(), Some("new.lan"));
        assert!(fake.values.borrow()[1] == old);
    }

    #[test]
    fn reopening_the_service_journal_restores_both_protocols() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::default();
        let host = Mac(fake.clone(), crate::mac_tun::tests::FakeDriver::default());
        {
            // Drop the raw lease without the normal Network cleanup.
            let targets = host.proxy(NonZeroU16::MIN).unwrap();
            let mut lease = bydlo_runtime::recovery::Lease::open(dir.path(), host).unwrap();
            lease.apply(targets).unwrap();
        }
        assert!(fake.values.borrow().iter().all(|v| v.enabled == Some(1)));
        let network = Network::open(
            dir.path(),
            Mac(fake.clone(), crate::mac_tun::tests::FakeDriver::default()),
            policy(),
        )
        .unwrap();
        assert_eq!(network.activity(), Activity::Idle);
        assert!(
            fake.values
                .borrow()
                .iter()
                .all(|v| v == &Settings::default())
        );
    }

    #[test]
    fn second_write_failure_rolls_back_first_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake {
            fail_https: true,
            ..Fake::default()
        };
        let mut network = Network::open(
            dir.path(),
            Mac(fake.clone(), crate::mac_tun::tests::FakeDriver::default()),
            policy(),
        )
        .unwrap();
        assert_eq!(network.start_proxy(NonZeroU16::MIN), Err(Refusal::Failed));
        assert_eq!(network.activity(), Activity::Idle);
        assert!(
            fake.values
                .borrow()
                .iter()
                .all(|v| v == &Settings::default())
        );
    }
}

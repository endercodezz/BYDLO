//! The report of the desktop app: the shared part, the helper and the component catalog.
use super::Session;
use crate::{
    components::{Id, Package},
    diagnostics::Diagnostics,
};
use std::fmt::Write;

impl Diagnostics {
    pub fn collect(&mut self, session: &mut Session) {
        self.receive(&mut session.events);
    }

    pub fn report(&self, device: bool, mock: bool, safe_dev: bool) -> String {
        self.text(device, mock, safe_dev, versions)
    }
}

fn versions(text: &mut String) {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let helper = crate::engines::helper::verified_version();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let helper: Option<&str> = None;
    let _ = writeln!(
        text,
        "helper.last_verified={} expected={} ipc={}",
        helper.unwrap_or("unknown"),
        crate::VERSION,
        bydlo_ipc::PROTOCOL_VERSION
    );
    for id in [
        Id::SingBox,
        Id::Xray,
        Id::AmneziaWg,
        Id::OpenVpn,
        Id::Zapret2,
        Id::Tpws,
        Id::FlowsealZapret,
    ] {
        if let Ok(package) = Package::current(id) {
            let _ = writeln!(text, "catalog.{}={}", id.as_str(), package.version());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{diagnostics::LIMIT, engines::Error};
    use bydlo_core::{
        profile::Secret,
        redaction::{Event, engine_event},
    };

    #[test]
    fn report_only_keeps_recent_event_codes() {
        let mut diagnostics = Diagnostics::default();
        diagnostics.push(Event::Connected);
        for _ in 0..LIMIT {
            diagnostics.push(engine_event(
                "ERROR server.example.org /home/test/config",
                &[],
            ));
        }
        diagnostics.push(engine_event(
            "fake-password 192.0.2.1",
            &[Secret::new("fake-password".into())],
        ));
        diagnostics.failure(Error::StartTimeout);
        let text = diagnostics.report(true, true, false);
        assert!(text.contains("StartTimeout") && text.contains("mode=tun"));
        assert!(text.ends_with("Redacted"));
        assert_eq!(text.matches(" Error").count(), LIMIT - 1);
        for excluded in [
            "Connected",
            "server.example.org",
            "/home/test",
            "fake-password",
            "192.0.2.1",
        ] {
            assert!(!text.contains(excluded));
        }
    }
}

//! Import from the clipboard, files, QR images and other apps. Content from another app is
//! shown first and added only after the user confirms it.
use super::{
    generated::{Desktop, Notice},
    shared::profile_error,
    transfer::{Documents, Pending, active, background, preview},
};
use bydlo_runtime::{
    IMPORT_BYTES,
    import::{self, Error, Parsed, Subscription, openvpn},
    profiles::Profiles,
    storage::Store,
    transfer::{
        Contents,
        documents::{Kind, Opened},
    },
};
use slint::ComponentHandle;
use std::{cell::RefCell, path::Path, rc::Rc, sync::Arc};
use zeroize::Zeroizing;

type Login = (Box<openvpn::Config>, Option<String>);

#[derive(Clone)]
pub(crate) struct Importer {
    store: Arc<Store>,
    profiles: Rc<RefCell<Profiles>>,
    /// The sheet that asks before an import.
    pending: Rc<RefCell<Pending>>,
    /// An OpenVPN file that waits for its login.
    login: Rc<RefCell<Option<Login>>>,
}

impl Importer {
    pub(crate) fn bind(
        ui: &Desktop,
        store: Arc<Store>,
        profiles: Rc<RefCell<Profiles>>,
        documents: Rc<dyn Documents>,
        pending: Rc<RefCell<Pending>>,
    ) -> Self {
        let importer = Self {
            store,
            profiles,
            pending,
            login: Rc::default(),
        };

        let weak = ui.as_weak();
        ui.on_import_source(move |source| {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_notice(Notice::None);
            let asked = match source {
                0 => documents.paste(),
                2 => documents.open(Kind::Image),
                _ => documents.open(Kind::Config),
            };
            if !asked {
                ui.set_notice(Notice::ReadFailed);
            }
        });

        let weak = ui.as_weak();
        let this = importer.clone();
        ui.on_login_submit(move |user, password| {
            let Some(ui) = weak.upgrade() else {
                return true;
            };
            let Some((mut config, name)) = this.login.borrow_mut().take() else {
                return true;
            };
            if config.set_credentials(&user, &password).is_err() {
                *this.login.borrow_mut() = Some((config, name));
                return false;
            }
            match import::openvpn_import(*config, name) {
                Ok(data) => this.add(&ui, data),
                Err(_) => ui.set_notice(Notice::OpenvpnRejected),
            }
            true
        });
        let login = importer.login.clone();
        ui.on_login_cancel(move || {
            login.borrow_mut().take();
        });
        importer
    }

    /// Recognize the content off the UI thread: a QR image may take a while.
    pub(crate) fn opened(&self, ui: &Desktop, opened: Opened) {
        let shared = opened.shared;
        let this = self.clone();
        ui.set_loading(true);
        background(
            ui,
            move || parse(opened),
            move |ui, result| {
                ui.set_loading(false);
                match result {
                    Ok(Parsed::Login(config, name)) => {
                        *this.login.borrow_mut() = Some((config, name));
                        ui.set_login_open(true);
                    }
                    Ok(Parsed::Ready(data)) if shared => this.ask(ui, data),
                    Ok(Parsed::Ready(data)) => this.add(ui, data),
                    Err(notice) => ui.set_notice(notice),
                }
            },
        );
    }

    /// Content from another app is added only after the user has seen it.
    fn ask(&self, ui: &Desktop, data: Subscription) {
        let report = import::ImportReport::of(&data);
        let contents = Contents {
            profiles: data.profiles,
            ..Contents::default()
        };
        preview(ui, &self.pending, contents, report);
    }

    fn add(&self, ui: &Desktop, data: Subscription) {
        let active = active(ui);
        let profiles = self.profiles.borrow().clone();
        let store = self.store.clone();
        let saved = self.profiles.clone();
        ui.set_loading(true);
        background(
            ui,
            move || import::add(profiles, Some(&store), data, active),
            move |ui, result| {
                ui.set_loading(false);
                match result {
                    Ok(added) => {
                        ui.show_profiles(&added.profiles, added.index);
                        *saved.borrow_mut() = added.profiles;
                        if active.is_none() {
                            ui.invoke_profile_selected(ui.get_selected());
                        }
                        if added.report != import::ImportReport::default() {
                            ui.show_import_report(&added.report);
                            ui.set_notice(Notice::ImportReport);
                        } else if active.is_some() {
                            ui.set_notice(Notice::ProfilesAdded);
                        }
                    }
                    Err(error) => ui.set_notice(profile_error(error)),
                }
            },
        );
    }
}

fn parse(opened: Opened) -> Result<Parsed, Notice> {
    let bytes = Zeroizing::new(opened.bytes);
    if bytes.len() > IMPORT_BYTES {
        return Err(Notice::ReadFailed);
    }
    if opened.kind == Kind::Image {
        return import::parse_qr_image(&bytes)
            .map(Parsed::Ready)
            .map_err(|e| {
                if import::unsupported_options(&e) {
                    Notice::UnsupportedOptions
                } else {
                    Notice::InvalidQr
                }
            });
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Notice::InvalidSubscription)?;
    let name = opened.name.and_then(|name| {
        let stem = Path::new(&name).file_stem()?;
        Some(stem.to_string_lossy().into_owned())
    });
    import::parse_text(text, name).map_err(|error| match error {
        Error::UnsupportedOptions => Notice::UnsupportedOptions,
        Error::Links => Notice::InvalidSubscription,
        Error::AmneziaWg => Notice::AwgRejected,
        Error::OpenVpn => Notice::OpenvpnRejected,
        Error::Custom(_) => Notice::CustomRejected,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use crate::transfer::{finish_report, tests::Fake};

    fn content(kind: Kind, name: Option<&str>, text: &str) -> Opened {
        Opened {
            kind,
            shared: false,
            name: name.map(Into::into),
            bytes: text.into(),
        }
    }

    #[test]
    fn files_are_recognized_by_content_and_errors_name_the_source() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let conf = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\n[Peer]\nPublicKey={key}\nEndpoint=203.0.113.7:51820\nAllowedIPs=0.0.0.0/0\n"
        );
        let Ok(Parsed::Ready(data)) = parse(content(Kind::Config, Some("Office.conf"), &conf))
        else {
            panic!("a tunnel expected");
        };
        assert_eq!(data.profiles[0].profile.name.as_deref(), Some("Office"));
        let ovpn = "client\ndev tun\nremote vpn.example.org 1194\nauth-user-pass\n<ca>\n\
                    -----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n";
        assert!(matches!(
            parse(content(Kind::Config, None, ovpn)),
            Ok(Parsed::Login(_, None))
        ));
        let failed = |kind, text: &str| parse(content(kind, None, text)).err();
        let hook = format!("{conf}PostUp=x\n");
        assert_eq!(failed(Kind::Config, &hook), Some(Notice::AwgRejected));
        assert_eq!(
            failed(Kind::Config, "client\nremote a 1\nup x\n"),
            Some(Notice::OpenvpnRejected)
        );
        assert_eq!(
            failed(Kind::Config, "bad"),
            Some(Notice::InvalidSubscription)
        );
        assert_eq!(failed(Kind::Image, "bad"), Some(Notice::InvalidQr));
        // The user's own JSON follows the same rules as on the desktop.
        let own = r#"{"outbounds":[{"type":"direct"}]}"#;
        assert!(matches!(
            parse(content(Kind::Config, None, own)),
            Ok(Parsed::Ready(_))
        ));
        let tun = r#"{"inbounds":[{"type":"tun"}],"outbounds":[{"type":"direct"}]}"#;
        assert_eq!(failed(Kind::Config, tun), Some(Notice::CustomRejected));
    }

    // Called from the crate's only Slint test.
    pub(crate) fn content_is_imported_or_previewed() {
        let ui = Desktop::new().unwrap();
        let fake = Rc::new(Fake::default());
        let importer = Importer::bind(
            &ui,
            Arc::new(Store::at("unused".into())),
            Rc::default(),
            Rc::new(fake.clone()),
            Rc::default(),
        );
        for source in 0..3 {
            ui.invoke_import_source(source);
        }
        assert_eq!(
            *fake.opened.borrow(),
            [None, Some(Kind::Config), Some(Kind::Image)]
        );
        let ask = |text: &str| {
            let Ok(Parsed::Ready(data)) = import::parse_text(text, None) else {
                panic!("not a list of servers");
            };
            importer.ask(&ui, data);
        };
        let skipped = || (ui.get_transfer_invalid(), ui.get_transfer_options());
        let home = "socks://user:secret@example.org:1080#Home";
        // Entries that cannot be imported are counted before and after the answer.
        ask(&format!("{home}\nunknown://example.org\n"));
        assert_eq!(skipped(), (1, 0));
        let report = std::mem::take(&mut importer.pending.borrow_mut().report);
        finish_report(&ui, report, 2);
        assert_eq!(ui.get_notice(), Notice::ImportReport);
        assert_eq!(
            (ui.get_import_invalid(), ui.get_import_duplicates()),
            (1, 2)
        );
        ask(
            "proxies:\n  - {type: trojan, name: A, server: a.example, port: 443, password: p, x: 1}\n  - {type: snell, name: B, server: b.example, port: 1}\n",
        );
        assert_eq!(skipped(), (1, 1));
        ui.set_notice(Notice::None);
        ask(home);
        assert_eq!(skipped(), (0, 0));
        finish_report(&ui, import::ImportReport::default(), 1);
        assert_eq!(ui.get_notice(), Notice::None);
        assert_eq!(ui.get_transfer_step(), 3);
        use slint::Model;
        let rows: Vec<_> = ui.get_transfer_preview().iter().collect();
        assert_eq!(rows, ["Home · SOCKS"]);
        assert!(importer.profiles.borrow().labels().next().is_none());
        ui.invoke_cancel_transfer();
        ui.set_transfer_step(0);
    }
}

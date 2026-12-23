//! Public profile data and the separate credentials produced during import.
use std::{fmt, num::NonZeroU16, str::FromStr};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: Option<String>,
    pub host: String,
    pub port: NonZeroU16,
    pub protocol: Protocol,
    pub transport: Option<String>,
    pub security: Option<String>,
    pub server_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Protocol {
    Socks,
    Http,
    Vless,
    Vmess {
        alter_id: u32,
        cipher: Option<String>,
    },
    Trojan,
    Shadowsocks {
        method: String,
    },
    Hysteria2,
    Tuic,
    /// Device-mode tunnel. Host and port name the first remote; the rest is in the credentials.
    OpenVpn,
    AmneziaWg,
    /// The user's own JSON for one engine, local proxy only (ADR-0017).
    Custom {
        engine: crate::engine::Engine,
    },
}

impl Protocol {
    /// These profiles always use the helper, regardless of the desktop proxy settings.
    pub fn requires_device_mode(&self) -> bool {
        matches!(self, Self::OpenVpn | Self::AmneziaWg)
    }
}

/// Only explicit access can reveal a value, and the owned memory is zeroized on drop.
/// This covers the value itself. Copies made by the UI toolkit, by Serde while it reads
/// JSON, by the allocator before a buffer grew or by the OS are out of reach (ADR-0005).
/// ```compile_fail
/// use bydlo_core::profile::Secret;
/// println!("{:?}", Secret::new(String::new()));
/// ```
/// ```compile_fail
/// use bydlo_core::profile::Secret;
/// println!("{}", Secret::new(String::new()));
/// ```
/// A type that cannot be zeroized cannot become a secret.
/// ```compile_fail
/// use bydlo_core::profile::Secret;
/// struct Plain;
/// let _ = Secret::new(Plain);
/// ```
#[allow(missing_debug_implementations)] // ADR-0005
#[derive(PartialEq, Eq)]
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }
    pub fn expose(&self) -> &T {
        &self.0
    }
}
impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

/// The UUID that authorizes a VLESS, VMess or TUIC user. `uuid::Uuid` cannot be zeroized.
#[allow(missing_debug_implementations)] // ADR-0005
#[derive(Clone, PartialEq, Eq)]
pub struct UserId([u8; 16]);

impl FromStr for UserId {
    type Err = uuid::Error;
    fn from_str(text: &str) -> Result<Self, uuid::Error> {
        Uuid::parse_str(text).map(|id| Self(id.into_bytes()))
    }
}
impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(Uuid::from_bytes_ref(&self.0), f)
    }
}
impl Zeroize for UserId {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[allow(missing_debug_implementations)] // ADR-0005
#[derive(PartialEq, Eq)]
pub enum Credentials {
    Anonymous,
    Login {
        username: Secret<String>,
        password: Secret<String>,
    },
    Uuid(Secret<UserId>),
    Password(Secret<String>),
    Tuic {
        uuid: Secret<UserId>,
        password: Secret<String>,
    },
    /// Canonical configuration from [`crate::openvpn::Config::render`], keys and login included.
    OpenVpn(Secret<String>),
    /// Canonical `.conf` including private and preshared keys.
    AmneziaWg(Secret<String>),
    /// The whole document of [`crate::custom`].
    Custom(Secret<String>),
}

#[allow(missing_debug_implementations)] // ADR-0005
#[derive(PartialEq, Eq)]
pub struct ImportedProfile {
    pub profile: Profile,
    pub credentials: Credentials,
    /// Unclassified parameters can contain keys, tokens, or plugin passwords.
    pub options: Secret<Vec<(String, String)>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zeroized_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn every_secret_is_zeroized_on_drop() {
        zeroized_on_drop::<Secret<String>>();
        zeroized_on_drop::<Secret<Vec<u8>>>();
        zeroized_on_drop::<Secret<[u8; 32]>>();
        zeroized_on_drop::<Secret<UserId>>();
        zeroized_on_drop::<Secret<Vec<(String, String)>>>();
    }

    #[test]
    fn drop_zeroizes_the_value() {
        use std::{cell::Cell, rc::Rc};
        struct Probe(Rc<Cell<usize>>);
        impl Zeroize for Probe {
            fn zeroize(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let calls = Rc::new(Cell::new(0));
        drop(Secret::new(Probe(calls.clone())));
        assert_eq!(calls.get(), 1);
        let mut id: UserId = "11111111-2222-3333-4444-555555555555".parse().unwrap();
        assert_eq!(id.to_string(), "11111111-2222-3333-4444-555555555555");
        id.zeroize();
        assert_eq!(id.0, [0; 16]);
    }
}

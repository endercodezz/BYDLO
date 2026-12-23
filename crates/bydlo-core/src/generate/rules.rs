//! User choices for traffic that skips the VPN, and the DNS server of device mode.
use std::{collections::BTreeSet, net::Ipv4Addr};

/// Also the limits of the helper: it accepts nothing that the application would refuse.
const MAX_DOMAINS: usize = 500;
const MAX_APPS: usize = 100;
const MAX_PACKAGES_TEXT: usize = 4096;
const RUSSIAN: [&str; 3] = ["ru", "su", "xn--p1ai"];

/// Everything the user can add to the generated document. No other rules exist.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Rules {
    /// Domain suffixes that go directly.
    pub domains: BTreeSet<String>,
    /// Program file names that go directly. Device mode with sing-box only.
    pub apps: BTreeSet<String>,
    /// DNS server of device mode, `None` for the platform default.
    pub dns: Option<Ipv4Addr>,
}

impl Rules {
    #[must_use]
    pub fn except_russian(mut self) -> Self {
        self.domains.extend(RUSSIAN.map(str::to_owned));
        self
    }

    pub(crate) fn valid(&self) -> bool {
        // The Russian preset does not count against the user's own list.
        self.domains.len() <= MAX_DOMAINS + RUSSIAN.len()
            // The parser writes lower case only.
            && self.domains.iter().all(|d| {
                crate::valid_domain(d) && !d.bytes().any(|b| b.is_ascii_uppercase())
            })
            && self.apps.len() <= MAX_APPS
            && self.apps.iter().all(|a| valid_app(a))
            && self.dns.is_none_or(valid_dns)
    }
}

/// A server that can be reached both from the tunnel and from the physical interface.
pub(super) fn valid_dns(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    a != 0
        && a < 224
        && !ip.is_loopback()
        && !ip.is_link_local()
        // Addresses of our own interface.
        && !([a, b, c] == [172, 19, 0] && d < 4)
}

/// `None` inside `Some` is an empty field: use the platform default.
pub fn parse_dns(text: &str) -> Option<Option<Ipv4Addr>> {
    let text = text.trim();
    if text.is_empty() {
        return Some(None);
    }
    text.parse().ok().filter(|ip| valid_dns(*ip)).map(Some)
}

/// A program file name without a path.
fn valid_app(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name.trim() == name
        && ![".", ".."].contains(&name)
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ',' | '"' | '*'))
}

/// A list separated by commas, spaces or lines. International names become punycode.
/// One bad entry refuses the whole list: a skipped exclusion would go unnoticed.
pub fn parse_domains(text: &str) -> Option<BTreeSet<String>> {
    let domains = text
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(|name| {
            let name = name.strip_prefix("*.").unwrap_or(name);
            match url::Host::parse(name.strip_suffix('.').unwrap_or(name)) {
                Ok(url::Host::Domain(d)) if crate::valid_domain(&d) => Some(d),
                _ => None,
            }
        })
        .collect::<Option<BTreeSet<_>>>()?;
    (domains.len() <= MAX_DOMAINS).then_some(domains)
}

/// Names separated by commas or lines, because a program name can contain spaces.
pub fn parse_apps(text: &str) -> Option<BTreeSet<String>> {
    let apps = text
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|name| valid_app(name).then(|| name.to_owned()))
        .collect::<Option<BTreeSet<_>>>()?;
    (apps.len() <= MAX_APPS).then_some(apps)
}

/// Android package names separated by commas. A name never contains anything that could start
/// another command of the interface description.
pub fn parse_packages(text: &str) -> Option<BTreeSet<String>> {
    if text.len() > MAX_PACKAGES_TEXT {
        return None;
    }
    text.split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| {
            let valid = name.contains('.')
                && name.split('.').all(|part| {
                    part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                        && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                });
            valid.then(|| name.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_normalized_and_one_bad_entry_refuses_them() {
        let domains = parse_domains("Example.org, *.пример.рф\nexample.org; local.").unwrap();
        assert_eq!(
            domains.into_iter().collect::<Vec<_>>(),
            ["example.org", "local", "xn--e1afmkfd.xn--p1ai"]
        );
        assert!(parse_domains(" ,\n").unwrap().is_empty());
        for bad in [
            "https://example.org",
            "example.org/path",
            "1.1.1.1",
            "::1",
            "a_b.org",
            "example.org, -bad",
        ] {
            assert!(parse_domains(bad).is_none(), "{bad}");
        }
        let many: String = (0..=MAX_DOMAINS).map(|i| format!("d{i}.org ")).collect();
        assert!(parse_domains(&many).is_none());

        let apps = parse_apps("Google Chrome, firefox.exe,,firefox.exe").unwrap();
        assert_eq!(
            apps.into_iter().collect::<Vec<_>>(),
            ["Google Chrome", "firefox.exe"]
        );
        for bad in ["/usr/bin/curl", "C:\\a.exe", "..", "*"] {
            assert!(parse_apps(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn dns_must_be_a_reachable_ipv4_server() {
        assert_eq!(parse_dns("  "), Some(None));
        assert_eq!(parse_dns(" 9.9.9.9 "), Some(Some([9, 9, 9, 9].into())));
        assert_eq!(
            parse_dns("192.168.1.1"),
            Some(Some([192, 168, 1, 1].into()))
        );
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "172.19.0.2",
            "224.0.0.1",
            "255.255.255.255",
            "dns.example.org",
            "9.9.9.9:53",
            "2620:fe::fe",
        ] {
            assert_eq!(parse_dns(bad), None, "{bad}");
        }
    }
}

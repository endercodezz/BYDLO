//! Current user's desktop proxy on Linux: GNOME-family `gsettings` and KDE
//! `kioslaverc`. Only the HTTP and HTTPS proxy and the proxy mode are touched;
//! ignore lists, PAC addresses, SOCKS and authentication stay as they are.
use std::{io, num::NonZeroU16};
#[cfg(target_os = "linux")]
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Proxy settings backend of a desktop session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Desktop {
    /// GNOME, Cinnamon, MATE, Budgie, Unity, Pantheon: `org.gnome.system.proxy`.
    Gnome,
    /// Plasma: `kioslaverc`, read by KIO and Qt applications.
    Kde,
}

const GNOME: [(&str, &str); 5] = [
    ("org.gnome.system.proxy", "mode"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
];
const KDE: [&str; 3] = ["ProxyType", "httpProxy", "httpsProxy"];
const KDE_GROUP: &str = "Proxy Settings";
const LOOPBACK: &str = "127.0.0.1";
const MAX_VALUE: usize = 1024;

impl Desktop {
    /// From `XDG_CURRENT_DESKTOP`; `None` for desktops without a known proxy store.
    pub fn detect() -> Option<Self> {
        Self::from_session(&std::env::var("XDG_CURRENT_DESKTOP").ok()?)
    }
    fn from_session(value: &str) -> Option<Self> {
        let names: Vec<_> = value.split(':').map(str::to_ascii_uppercase).collect();
        if names.iter().any(|name| name == "KDE") {
            return Some(Self::Kde);
        }
        names
            .iter()
            .any(|name| {
                matches!(
                    name.as_str(),
                    "GNOME"
                        | "GNOME-FLASHBACK"
                        | "UNITY"
                        | "CINNAMON"
                        | "X-CINNAMON"
                        | "MATE"
                        | "BUDGIE"
                        | "PANTHEON"
                )
            })
            .then_some(Self::Gnome)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gnome => "gnome",
            Self::Kde => "kde",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "gnome" => Some(Self::Gnome),
            "kde" => Some(Self::Kde),
            _ => None,
        }
    }
    fn len(self) -> usize {
        match self {
            Self::Gnome => GNOME.len(),
            Self::Kde => KDE.len(),
        }
    }
}

/// Runs a desktop settings tool and returns its standard output.
pub trait Tool {
    fn run(&mut self, program: &str, args: &[&str]) -> io::Result<String>;
}

/// Shared by all key reads, writes and notifications in one operation.
#[cfg(target_os = "linux")]
pub const BUDGET: Duration = Duration::from_secs(3);

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct System(Instant);

#[cfg(target_os = "linux")]
impl Default for System {
    fn default() -> Self {
        Self(Instant::now() + BUDGET)
    }
}

#[cfg(target_os = "linux")]
impl Tool for System {
    fn run(&mut self, program: &str, args: &[&str]) -> io::Result<String> {
        if Instant::now() >= self.0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(Some(_)) => return Err(io::Error::other("settings tool failed")),
                Ok(None) if Instant::now() < self.0 => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(result
                        .err()
                        .unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
                }
            }
        }
        // All supported values fit into a pipe. Do not wait for an inherited
        // descriptor, and reject tools producing more than a single value.
        let pipe = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        rustix::fs::fcntl_setfl(&pipe, rustix::fs::OFlags::NONBLOCK)?;
        let mut value = String::new();
        pipe.take((MAX_VALUE + 2) as u64)
            .read_to_string(&mut value)?;
        if value.len() > MAX_VALUE + 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    }
}

/// The values this module owns, in a fixed order per desktop.
pub fn loopback(desktop: Desktop, port: NonZeroU16) -> Vec<String> {
    match desktop {
        Desktop::Gnome => {
            let host = format!("'{LOOPBACK}'");
            vec![
                "'manual'".into(),
                host.clone(),
                port.to_string(),
                host,
                port.to_string(),
            ]
        }
        Desktop::Kde => {
            // The format the Plasma proxy settings page writes.
            let server = format!("http://{LOOPBACK} {port}");
            vec!["1".into(), server.clone(), server]
        }
    }
}

pub fn is_loopback(desktop: Desktop, values: &[String]) -> bool {
    let port = match desktop {
        Desktop::Gnome => values.get(2).map(String::as_str),
        Desktop::Kde => values
            .get(1)
            .and_then(|server| server.strip_prefix(&format!("http://{LOOPBACK} "))),
    };
    port.and_then(|port| port.parse().ok())
        .is_some_and(|port| loopback(desktop, port) == values)
}

/// Values must be safe to pass back to the settings tool on restore.
pub fn validate(desktop: Desktop, values: &[String]) -> io::Result<()> {
    let plain = |value: &String| {
        value.len() <= MAX_VALUE && !value.chars().any(char::is_control) && !value.starts_with('-')
    };
    let valid = values.len() == desktop.len()
        && values.iter().all(plain)
        && match desktop {
            Desktop::Gnome => {
                let quoted = |v: &str| {
                    v.len() >= 2
                        && ((v.starts_with('\'') && v.ends_with('\''))
                            || (v.starts_with('"') && v.ends_with('"')))
                };
                matches!(values[0].as_str(), "'none'" | "'manual'" | "'auto'")
                    && quoted(&values[1])
                    && quoted(&values[3])
                    && values[2].parse::<u16>().is_ok()
                    && values[4].parse::<u16>().is_ok()
            }
            Desktop::Kde => values[0].is_empty() || matches!(values[0].parse::<u8>(), Ok(0..=4)),
        };
    if valid {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Plasma 6 first; Plasma 5 ships only the unversioned-5 tools.
fn kde(tool: &mut impl Tool, base: &str, args: &[&str]) -> io::Result<String> {
    match tool.run(&format!("{base}6"), args) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            tool.run(&format!("{base}5"), args)
        }
        result => result,
    }
}

pub fn read_key(tool: &mut impl Tool, desktop: Desktop, index: usize) -> io::Result<String> {
    match desktop {
        Desktop::Gnome => {
            let &(schema, key) = GNOME.get(index).ok_or(io::ErrorKind::InvalidInput)?;
            tool.run("gsettings", &["get", schema, key])
                .map(|out| out.trim().to_owned())
        }
        Desktop::Kde => {
            let &key = KDE.get(index).ok_or(io::ErrorKind::InvalidInput)?;
            let args = ["--file", "kioslaverc", "--group", KDE_GROUP, "--key", key];
            kde(tool, "kreadconfig", &args)
                .map(|out| out.strip_suffix('\n').unwrap_or(&out).to_owned())
        }
    }
}

#[cfg(test)]
fn read_with(tool: &mut impl Tool, desktop: Desktop) -> io::Result<Vec<String>> {
    let values = (0..desktop.len())
        .map(|i| read_key(tool, desktop, i))
        .collect::<io::Result<Vec<_>>>()?;
    validate(desktop, &values)?;
    Ok(values)
}

pub fn write_key(
    tool: &mut impl Tool,
    desktop: Desktop,
    values: &[String],
    index: usize,
) -> io::Result<()> {
    validate(desktop, values)?;
    let value = values
        .get(index)
        .ok_or(io::ErrorKind::InvalidInput)?
        .as_str();
    match desktop {
        Desktop::Gnome => {
            let (schema, key) = GNOME[index];
            tool.run("gsettings", &["set", schema, key, value])?;
        }
        Desktop::Kde => {
            let mut args = vec![
                "--file",
                "kioslaverc",
                "--group",
                KDE_GROUP,
                "--key",
                KDE[index],
            ];
            args.push(if value.is_empty() { "--delete" } else { value });
            kde(tool, "kwriteconfig", &args)?;
        }
    }

    Ok(())
}

pub fn notify_kde(tool: &mut impl Tool) {
    // Running KIO applications reload on this signal; new ones read the file.
    let _ = tool.run(
        "dbus-send",
        &[
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ],
    );
}

#[cfg(test)]
/// Turning the proxy on writes the mode last; turning it off writes it first,
/// so a partial write never points the session at a half-written server.
pub fn write_with(tool: &mut impl Tool, desktop: Desktop, values: &[String]) -> io::Result<()> {
    validate(desktop, values)?;
    let enabling = matches!(values[0].as_str(), "'manual'" | "1");
    let mut order: Vec<usize> = (1..values.len()).collect();
    if enabling {
        order.push(0);
    } else {
        order.insert(0, 0);
    }
    for index in order {
        write_key(tool, desktop, values, index)?;
    }
    if desktop == Desktop::Kde {
        notify_kde(tool);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// In-memory settings store; never runs a program.
    #[derive(Default)]
    struct Fake {
        values: BTreeMap<String, String>,
        calls: Vec<String>,
        plasma5: bool,
        fail_on: Option<String>,
    }
    impl Tool for Fake {
        fn run(&mut self, program: &str, args: &[&str]) -> io::Result<String> {
            self.calls.push(format!("{program} {}", args.join(" ")));
            if self.plasma5 && program.ends_with('6') {
                return Err(io::ErrorKind::NotFound.into());
            }
            match (program, args) {
                ("gsettings", ["get", schema, key]) => Ok(format!(
                    "{}\n",
                    self.values
                        .get(&format!("{schema} {key}"))
                        .ok_or(io::ErrorKind::Other)?
                )),
                ("gsettings", ["set", schema, key, value]) => {
                    if self.fail_on.as_deref() == Some(*key) {
                        return Err(io::ErrorKind::Other.into());
                    }
                    self.values
                        .insert(format!("{schema} {key}"), (*value).into());
                    Ok(String::new())
                }
                (p, [.., "--key", key]) if p.starts_with("kreadconfig") => Ok(format!(
                    "{}\n",
                    self.values.get(*key).cloned().unwrap_or_default()
                )),
                (p, [.., "--key", key, "--delete"]) if p.starts_with("kwriteconfig") => {
                    self.values.remove(*key);
                    Ok(String::new())
                }
                (p, [.., "--key", key, value]) if p.starts_with("kwriteconfig") => {
                    self.values.insert((*key).into(), (*value).into());
                    Ok(String::new())
                }
                ("dbus-send", _) => Err(io::ErrorKind::NotFound.into()),
                _ => Err(io::ErrorKind::Unsupported.into()),
            }
        }
    }
    fn gnome() -> Fake {
        let mut fake = Fake::default();
        for ((schema, key), value) in GNOME
            .iter()
            .zip(["'none'", "''", "8080", "'proxy.lan'", "0"])
        {
            fake.values.insert(format!("{schema} {key}"), value.into());
        }
        fake
    }
    fn port(value: u16) -> NonZeroU16 {
        NonZeroU16::new(value).unwrap()
    }

    #[test]
    fn session_names_select_the_proxy_store() {
        for (session, desktop) in [
            ("GNOME", Some(Desktop::Gnome)),
            ("ubuntu:GNOME", Some(Desktop::Gnome)),
            ("X-Cinnamon", Some(Desktop::Gnome)),
            ("MATE", Some(Desktop::Gnome)),
            ("KDE", Some(Desktop::Kde)),
            ("kde", Some(Desktop::Kde)),
            ("COSMIC", None),
            ("sway", None),
            ("", None),
        ] {
            assert_eq!(Desktop::from_session(session), desktop, "{session}");
        }
        for desktop in [Desktop::Gnome, Desktop::Kde] {
            assert_eq!(Desktop::parse(desktop.as_str()), Some(desktop));
        }
        assert_eq!(Desktop::parse("Gnome"), None);
    }

    #[test]
    fn gnome_round_trip_restores_the_exact_previous_text() {
        let mut fake = gnome();
        let before = read_with(&mut fake, Desktop::Gnome).unwrap();
        let applied = loopback(Desktop::Gnome, port(2080));
        assert!(is_loopback(Desktop::Gnome, &applied));
        assert!(!is_loopback(Desktop::Gnome, &before));
        fake.calls.clear();
        write_with(&mut fake, Desktop::Gnome, &applied).unwrap();
        // The mode is switched on only after the server is in place.
        assert!(fake.calls.last().unwrap().ends_with("mode 'manual'"));
        assert_eq!(read_with(&mut fake, Desktop::Gnome).unwrap(), applied);
        fake.calls.clear();
        write_with(&mut fake, Desktop::Gnome, &before).unwrap();
        assert!(fake.calls[0].ends_with("mode 'none'"));
        assert_eq!(read_with(&mut fake, Desktop::Gnome).unwrap(), before);
    }

    #[test]
    fn failed_gnome_write_never_enables_the_proxy() {
        let mut fake = gnome();
        fake.fail_on = Some("port".into());
        assert!(
            write_with(
                &mut fake,
                Desktop::Gnome,
                &loopback(Desktop::Gnome, port(1))
            )
            .is_err()
        );
        assert_eq!(fake.values["org.gnome.system.proxy mode"], "'none'");
    }

    #[test]
    fn kde_round_trip_deletes_keys_that_were_absent_and_falls_back_to_plasma5() {
        for plasma5 in [false, true] {
            let mut fake = Fake {
                plasma5,
                ..Fake::default()
            };
            fake.values
                .insert("httpProxy".into(), "http://proxy.lan 3128".into());
            let before = read_with(&mut fake, Desktop::Kde).unwrap();
            assert_eq!(before, ["", "http://proxy.lan 3128", ""]);
            let applied = loopback(Desktop::Kde, port(2080));
            assert_eq!(applied[1], "http://127.0.0.1 2080");
            assert!(is_loopback(Desktop::Kde, &applied));
            write_with(&mut fake, Desktop::Kde, &applied).unwrap();
            assert_eq!(read_with(&mut fake, Desktop::Kde).unwrap(), applied);
            write_with(&mut fake, Desktop::Kde, &before).unwrap();
            assert!(!fake.values.contains_key("ProxyType"));
            assert!(!fake.values.contains_key("httpsProxy"));
            assert_eq!(read_with(&mut fake, Desktop::Kde).unwrap(), before);
            assert!(fake.calls.iter().any(|call| call.starts_with("dbus-send")));
            assert_eq!(
                fake.calls
                    .iter()
                    .any(|call| call.starts_with("kwriteconfig5")),
                plasma5
            );
        }
    }

    #[test]
    fn unsafe_or_foreign_values_are_never_written() {
        let mut ok = loopback(Desktop::Gnome, port(80));
        assert!(validate(Desktop::Gnome, &ok).is_ok());
        for (index, value) in [
            (0, "'socks'"),
            (1, "unquoted"),
            (2, "70000"),
            (3, "'bad\nhost'"),
            (1, "-'x'"),
        ] {
            let mut values = ok.clone();
            values[index] = value.into();
            assert!(validate(Desktop::Gnome, &values).is_err(), "{value}");
            let mut fake = gnome();
            assert!(write_with(&mut fake, Desktop::Gnome, &values).is_err());
            assert!(fake.calls.is_empty());
        }
        ok.pop();
        assert!(validate(Desktop::Gnome, &ok).is_err());
        let mut kde = loopback(Desktop::Kde, port(80));
        kde[0] = "5".into();
        assert!(validate(Desktop::Kde, &kde).is_err());
        kde[0] = String::new();
        kde[2] = "x".repeat(MAX_VALUE + 1);
        assert!(validate(Desktop::Kde, &kde).is_err());
        let mut other = loopback(Desktop::Kde, port(80));
        other[2] = "http://127.0.0.1 81".into();
        assert!(!is_loopback(Desktop::Kde, &other));
    }
}

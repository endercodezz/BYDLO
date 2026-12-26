//! Closed zapret2 configuration (ADR-0010). The helper rebuilds plans locally from the
//! selected preset. Paths are relative to its private working directory, never supplied by
//! an IPC caller. Windows presets are reviewed Flowseal templates; Linux presets are BYDLO's.
mod flowseal;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const NATIVE_SPLIT: &str = "native-split";
const NATIVE_DISORDER: &str = "native-disorder";

/// A preset identifier. Only embedded presets can be named, so a deserialized value
/// never selects arguments from outside the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Strategy(&'static str);

impl Serialize for Strategy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}
impl<'de> Deserialize<'de> for Strategy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = String::deserialize(deserializer)?;
        Self::named(&id).ok_or_else(|| serde::de::Error::custom("unknown Zapret strategy"))
    }
}

impl Strategy {
    pub const GENERAL: Self = Self("general");
    pub const NATIVE_SPLIT: Self = Self(NATIVE_SPLIT);
    pub const NATIVE_DISORDER: Self = Self(NATIVE_DISORDER);

    pub fn named(id: &str) -> Option<Self> {
        flowseal::STRATEGIES
            .iter()
            .map(|(name, _, _)| *name)
            .chain([NATIVE_SPLIT, NATIVE_DISORDER])
            .find(|name| *name == id)
            .map(Self)
    }
    pub fn id(self) -> &'static str {
        self.0
    }
    /// Upstream name shown as-is in the interface, e.g. "FAKE TLS AUTO ALT2".
    pub fn label(self) -> &'static str {
        flowseal::STRATEGIES
            .iter()
            .find(|(name, _, _)| *name == self.0)
            .map_or(self.0, |(_, label, _)| *label)
    }
    fn template(self) -> Option<&'static str> {
        flowseal::STRATEGIES
            .iter()
            .find(|(name, _, _)| *name == self.0)
            .map(|(_, _, template)| *template)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameFilter {
    Off,
    Tcp,
    Udp,
    All,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub strategy: Strategy,
    pub game_filter: GameFilter,
    pub include: String,
    pub exclude: String,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("strategy", &self.strategy)
            .field("game_filter", &self.game_filter)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported Zapret strategy on this platform")]
    Platform,
    #[error("invalid Zapret domain at line {0}")]
    Domain(usize),
    #[error("Zapret domain list too large")]
    Size,
    #[error("embedded Zapret preset failed validation")]
    Template,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Linux,
}

impl Platform {
    pub fn strategies(self) -> Vec<Strategy> {
        match self {
            Self::Windows => flowseal::STRATEGIES
                .iter()
                .map(|(name, _, _)| Strategy(name))
                .collect(),
            Self::Linux => vec![Strategy::NATIVE_SPLIT, Strategy::NATIVE_DISORDER],
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Nft {
    pub create: String,
    pub remove: String,
}

pub struct Plan {
    pub platform: Platform,
    pub args: Vec<String>,
    pub nft: Option<Nft>,
    lists: Vec<(&'static str, String)>,
}

/// Domain lists can reveal user activity.
impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

fn domains(text: &str) -> Result<String, Error> {
    if text.len() > crate::limits::DOMAIN_LIST_BYTES {
        return Err(Error::Size);
    }
    let mut names = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        let name = line.split('#').next().unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        if !name.contains('.') || !crate::valid_domain(name) {
            return Err(Error::Domain(i + 1));
        }
        names.insert(name.to_ascii_lowercase());
    }
    Ok(names.into_iter().map(|name| name + "\n").collect())
}

/// Options a preset may use. Anything else (debug logs, pid files, user switches,
/// auto host lists, raw filters, file blobs) is refused.
const OPTIONS: &[&str] = &[
    "wf-tcp-out",
    "wf-udp-out",
    "qnum",
    "fwmark",
    "lua-init",
    "template",
    "import",
    "new",
    "name",
    "filter-tcp",
    "filter-udp",
    "filter-l7",
    "payload",
    "out-range",
    "lua-desync",
    "hostlist",
    "hostlist-exclude",
    "hostlist-domains",
    "hostlist-exclude-domains",
    "ipset",
    "ipset-exclude",
    "blob",
    "ipcache-lifetime",
    "ipcache-hostname",
];
/// Inline Lua reviewed in the embedded Flowseal presets.
const INLINE_LUA: &[&str] = &["zero256=string.rep(string.char(0),256)"];
const LISTS: &str = r"lists\";
const LUA: &str = r"lua\";

/// Every argument of an embedded preset must pass before a plan is returned.
fn check(platform: Platform, arg: &str) -> Result<(), Error> {
    let (option, value) = arg
        .strip_prefix("--")
        .map(|rest| rest.split_once('=').unwrap_or((rest, "")))
        .ok_or(Error::Template)?;
    let unsafe_text = arg.contains(['"', '^', '&', '|', '%', '`', '\n', '\r'])
        || arg.contains("..")
        || arg.contains("luaexec");
    if unsafe_text || !OPTIONS.contains(&option) {
        return Err(Error::Template);
    }
    let file = |prefix: &str, names: &[&str]| {
        value
            .strip_prefix(prefix)
            .is_some_and(|name| names.contains(&name))
    };
    let ok = match option {
        "lua-init" => match platform {
            Platform::Windows => {
                value
                    .strip_prefix('@')
                    .is_some_and(|v| file_in(v, LUA, flowseal::LUA))
                    || INLINE_LUA.contains(&value)
            }
            Platform::Linux => matches!(value, "@lua/zapret-lib.lua" | "@lua/zapret-antidpi.lua"),
        },
        "hostlist" | "hostlist-exclude" | "ipset" | "ipset-exclude" => match platform {
            Platform::Windows => value.starts_with(LISTS) && !value[LISTS.len()..].contains('\\'),
            Platform::Linux => file("", &LINUX_LISTS),
        },
        "blob" => value.split_once(":0x").is_some_and(|(name, hex)| {
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
        }),
        _ => !value.contains(['\\', '/', '@']),
    };
    if ok { Ok(()) } else { Err(Error::Template) }
}

fn file_in(value: &str, prefix: &str, names: &[&str]) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|name| names.contains(&name))
}

impl Plan {
    /// Relative to the verified zapret2 package root. Never search PATH.
    pub fn executable(&self) -> &'static str {
        match self.platform {
            Platform::Windows => "winws2.exe",
            Platform::Linux => "nfqws2",
        }
    }

    /// Read-only data the preset loads. On Windows it comes from the verified Flowseal
    /// package (`bin\`, `lists\`, `lua\`); on Linux from the zapret2 package (`lua/`).
    /// Flowseal `blobs.lua` loads every blob, so all of them are staged.
    pub fn resources(&self) -> BTreeSet<String> {
        match self.platform {
            Platform::Windows => {
                let user: BTreeSet<_> = self.lists().map(|(name, _)| name).collect();
                self.args
                    .iter()
                    .filter_map(|arg| arg.split_once('=').map(|(_, value)| value))
                    .map(|value| value.trim_start_matches('@'))
                    .filter(|value| value.starts_with(LISTS) || value.starts_with(LUA))
                    .filter(|value| !user.contains(value))
                    .map(String::from)
                    .chain(flowseal::BLOBS.iter().map(|blob| format!(r"bin\{blob}")))
                    .collect()
            }
            Platform::Linux => ["lua/zapret-lib.lua", "lua/zapret-antidpi.lua"]
                .map(String::from)
                .into(),
        }
    }

    pub fn lists(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.lists.iter().map(|(name, data)| (*name, data.as_str()))
    }
}

impl Settings {
    pub fn plan(&self, platform: Platform) -> Result<Plan, Error> {
        if !platform.strategies().contains(&self.strategy) {
            return Err(Error::Platform);
        }
        let include = domains(&self.include)?;
        let exclude = domains(&self.exclude)?;
        let tcp = matches!(self.game_filter, GameFilter::Tcp | GameFilter::All);
        let udp = matches!(self.game_filter, GameFilter::Udp | GameFilter::All);
        let plan = match self.strategy.template() {
            Some(template) => windows(template, tcp, udp, include, exclude),
            None => linux(self.strategy, tcp, udp, include, exclude),
        };
        for arg in &plan.args {
            check(plan.platform, arg)?;
        }
        Ok(plan)
    }
}

/// Flowseal presets. The optional "YouTube WS" profile is not offered yet, so its
/// placeholders are dropped. Port "12" is Flowseal's value for a disabled game filter.
fn windows(template: &str, tcp: bool, udp: bool, include: String, exclude: String) -> Plan {
    let args = template
        .lines()
        .filter(|line| !matches!(*line, "%YoutubeWSOptions%" | "%YoutubeWSProfile%" | ""))
        .map(|arg| {
            arg.replace("%GameFilterTCP%", if tcp { "1024-65535" } else { "12" })
                .replace("%GameFilterUDP%", if udp { "1024-65535" } else { "12" })
        })
        .collect();
    Plan {
        platform: Platform::Windows,
        args,
        nft: None,
        lists: vec![
            (r"lists\list-general-user.txt", include),
            (r"lists\list-exclude-user.txt", exclude),
            (r"lists\ipset-exclude-user.txt", String::new()),
        ],
    }
}

/// Private nftables table of the Linux backend.
const TABLE: &str = "bydlo_zapret";
/// Outgoing packets of one connection that nfqws2 sees.
const START_PACKETS: u8 = 20;
/// Removes the private table whether or not it still exists, so a rollback after a
/// crash or an external deletion never gets stuck. Only run while the helper journal
/// records that this helper created the table.
pub const NFT_REMOVE: &str = "add table inet bydlo_zapret\ndelete table inet bydlo_zapret\n";

const LINUX_LISTS: [&str; 3] = [
    "default-hosts.txt",
    "list-general-user.txt",
    "list-exclude-user.txt",
];

fn linux(strategy: Strategy, tcp: bool, udp: bool, include: String, exclude: String) -> Plan {
    const QUEUE: u16 = 21770;
    const MARK: &str = "0x40000000";
    let tcp = if tcp { "80,443,1024-65535" } else { "80,443" };
    let udp = if udp { "443,1024-65535" } else { "443" };
    let lists = [
        "--hostlist=default-hosts.txt",
        "--hostlist=list-general-user.txt",
        "--hostlist-exclude=list-exclude-user.txt",
    ];
    let split = if strategy == Strategy::NATIVE_DISORDER {
        "multidisorder"
    } else {
        "multisplit"
    };
    let mut args = vec![
        format!("--qnum={QUEUE}"),
        format!("--fwmark={MARK}"),
        "--lua-init=@lua/zapret-lib.lua".into(),
        "--lua-init=@lua/zapret-antidpi.lua".into(),
        format!("--filter-tcp={tcp}"),
        "--filter-l7=tls,http".into(),
    ];
    args.extend(lists.map(String::from));
    args.extend([
        "--payload=tls_client_hello,http_req".into(),
        format!("--lua-desync={split}:pos=1,midsld"),
        "--new".into(),
        format!("--filter-udp={udp}"),
        "--filter-l7=quic".into(),
    ]);
    args.extend(lists.map(String::from));
    args.extend(
        [
            "--payload=quic_initial",
            "--lua-desync=fake:blob=fake_default_quic:repeats=6",
        ]
        .map(String::from),
    );
    // Strategies change only the start of a connection, so the rest skips the queue. The limit
    // leaves room for a ClientHello in several packets and for retransmissions. Port 80 has
    // none: every HTTP request of a kept connection is changed.
    let start = format!("ct original packets 1-{START_PACKETS}");
    let limited = tcp.replacen("80,", "", 1);
    // Submit as one exclusive transaction. Never flush or adopt a pre-existing table.
    let create = format!(
        "create table inet {TABLE}\n\
        add chain inet {TABLE} output {{ type filter hook output priority mangle; policy accept; }}\n\
        add rule inet {TABLE} output meta mark & {MARK} != 0 return\n\
        add rule inet {TABLE} output tcp dport 80 queue num {QUEUE} bypass\n\
        add rule inet {TABLE} output tcp dport {{ {limited} }} {start} queue num {QUEUE} bypass\n\
        add rule inet {TABLE} output udp dport {{ {udp} }} {start} queue num {QUEUE} bypass\n"
    );
    Plan {
        platform: Platform::Linux,
        args,
        nft: Some(Nft {
            create,
            remove: NFT_REMOVE.into(),
        }),
        lists: vec![
            (
                "default-hosts.txt",
                include_str!("default-hosts.txt").into(),
            ),
            ("list-general-user.txt", include),
            ("list-exclude-user.txt", exclude),
        ],
    }
}

#[cfg(test)]
mod tests;

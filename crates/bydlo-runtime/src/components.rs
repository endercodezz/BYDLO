//! Bundled components (ADR-0013). Only the embedded catalog can select an archive or its digest.
//! The release archive carries every component of its platform under `components/`; it is verified
//! against the catalog and unpacked into the data directory before the first start. Nothing is
//! ever downloaded.
pub use bydlo_core::engine::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Cursor, Read},
    path::{Path, PathBuf},
};
use thiserror::Error;

const LOCK: &str = include_str!("../../../components/components.lock.json");
const MAX_EXPANDED: u64 = 512 * 1024 * 1024;

/// Lowercase SHA-256 as stored in the component catalog.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("component unavailable on this platform")]
    Unsupported,
    #[error("component is not installed")]
    Missing,
    #[error("archive size or SHA-256 mismatch")]
    Integrity,
    #[error("invalid component archive")]
    Archive,
    #[error("component storage unavailable")]
    Storage(#[from] io::Error),
}

#[derive(Debug, Deserialize)]
struct Release {
    license: String,
    /// Upstream release of a tool. Proxy engines use the generator schema instead.
    #[serde(default)]
    version: Option<String>,
    /// Built from pinned sources by the release workflow (ADR-0011), never downloaded:
    /// the asset URL only names the file inside the release archive.
    #[cfg(test)]
    #[serde(default)]
    build: Option<String>,
    assets: BTreeMap<String, Asset>,
}
#[derive(Debug, Deserialize)]
struct Asset {
    #[cfg(test)]
    build: Option<String>,
    url: String,
    size: u64,
    sha256: String,
}

/// Every archive BYDLO can install. Variants without a catalog entry or layout are unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Id {
    SingBox,
    Xray,
    /// bol-van/zapret2: `winws2`/`nfqws2`, WinDivert and the upstream Lua library.
    Zapret2,
    /// `tpws` of the first bol-van/zapret, only for macOS (ADR-0019).
    Tpws,
    /// Flowseal strategy data for zapret2: blobs, host lists and Flowseal Lua scripts.
    FlowsealZapret,
    AmneziaWg,
    OpenVpn,
}
impl From<Engine> for Id {
    fn from(engine: Engine) -> Self {
        match engine {
            Engine::SingBox => Self::SingBox,
            Engine::Xray => Self::Xray,
        }
    }
}
impl Id {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingBox => Engine::SingBox.as_str(),
            Self::Xray => Engine::Xray.as_str(),
            Self::Zapret2 => "zapret2",
            Self::Tpws => "tpws",
            Self::FlowsealZapret => "flowseal-zapret",
            Self::AmneziaWg => "amneziawg",
            Self::OpenVpn => "openvpn",
        }
    }
}

/// Where accepted archive members land. Anything not listed here is ignored.
#[derive(Debug, Default)]
struct Layout {
    /// Directory every accepted member lives under, with a trailing slash or empty.
    prefix: String,
    /// Relative path of the program to start, also required after extraction.
    executable: String,
    /// Optional single files: archive path below the prefix, destination path.
    files: Vec<(String, String)>,
    /// Flat directories: archive directory, destination directory, required extension.
    dirs: Vec<(&'static str, &'static str, &'static str)>,
    /// Windows Installer packages: the embedded cabinet stream that holds the files.
    /// Cabinet members are named by the package's file keys, never by paths.
    cabinet: Option<&'static str>,
}

/// Serialize publication and removal without blocking profile or settings writes.
pub(crate) fn component_lock(data: &Path) -> io::Result<File> {
    Ok(crate::storage::exclusive_lock(data, "components.lock")?)
}

/// One verified archive of the embedded catalog.
#[derive(Debug)]
pub struct Package {
    id: Id,
    version: String,
    license: String,
    asset: Asset,
    platform: String,
    #[cfg(test)]
    built: bool,
}

/// A proxy engine and its [`Package`].
#[derive(Debug)]
pub struct Component {
    engine: Engine,
    package: Package,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binary {
    Managed(PathBuf),
    /// Explicit user selection. No archive integrity claim.
    Custom(PathBuf),
}
impl Binary {
    pub fn path(&self) -> &Path {
        match self {
            Self::Managed(p) | Self::Custom(p) => p,
        }
    }
}

/// Where the macOS installer puts the component archives: next to the helper, writable only by
/// root. An application bundle keeps nothing but code next to its executable.
const MACOS_BUNDLE: &str = "/Library/Application Support/BYDLO";

/// Directory with `components/`: the one of the running program, as in the unpacked release
/// archive, unless the program runs from a macOS application bundle.
pub fn bundle_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(bundle_for(exe.parent()?, cfg!(target_os = "macos")))
}

/// A package that brings its own OpenVPN (NixOS) names it in this file beside the helper.
pub const OPENVPN_PATH: &str = "openvpn-path";

/// The package replaces the bundled OpenVPN.
pub fn external_openvpn() -> bool {
    cfg!(target_os = "linux") && bundle_dir().is_some_and(|dir| dir.join(OPENVPN_PATH).exists())
}

fn bundle_for(program_dir: &Path, macos: bool) -> PathBuf {
    if macos && program_dir.ends_with("Contents/MacOS") {
        MACOS_BUNDLE.into()
    } else {
        program_dir.to_owned()
    }
}

fn host() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

impl Component {
    pub fn current(engine: Engine) -> Result<Self, Error> {
        Self::for_target(engine, host())
    }
    fn for_target(engine: Engine, platform: String) -> Result<Self, Error> {
        Ok(Self {
            engine,
            package: Package::for_target(engine.into(), platform)?,
        })
    }
    pub fn package(&self) -> &Package {
        &self.package
    }
    pub fn engine(&self) -> Engine {
        self.engine
    }
}

impl Package {
    pub fn current(id: Id) -> Result<Self, Error> {
        Self::for_target(id, host())
    }
    fn for_target(id: Id, platform: String) -> Result<Self, Error> {
        let mut catalog: BTreeMap<String, Release> =
            serde_json::from_str(LOCK).map_err(|_| Error::Unsupported)?;
        let mut release = catalog.remove(id.as_str()).ok_or(Error::Unsupported)?;
        let asset = release.assets.remove(&platform).ok_or(Error::Unsupported)?;
        let version = match id {
            Id::SingBox => Some(Engine::SingBox.schema().to_owned()),
            Id::Xray => Some(Engine::Xray.schema().to_owned()),
            _ => release.version,
        }
        .ok_or(Error::Unsupported)?;
        let package = Self {
            id,
            version,
            license: release.license,
            #[cfg(test)]
            built: release.build.is_some() || asset.build.is_some(),
            asset,
            platform,
        };
        package.layout()?;
        Ok(package)
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn license(&self) -> &str {
        &self.license
    }
    pub fn url(&self) -> &str {
        &self.asset.url
    }
    pub fn size(&self) -> u64 {
        self.asset.size
    }
    pub fn sha256(&self) -> &str {
        &self.asset.sha256
    }
    /// Built by the release workflow and shipped only inside the release archive.
    #[cfg(test)]
    fn is_built(&self) -> bool {
        self.built
    }
    pub fn filename(&self) -> &str {
        self.url().rsplit('/').next().unwrap_or_default()
    }
    fn layout(&self) -> Result<Layout, Error> {
        let windows = self.platform.starts_with("windows-");
        let exe = if windows { ".exe" } else { "" };
        let same = |names: &[&str]| -> Vec<(String, String)> {
            names
                .iter()
                .map(|name| (name.to_string(), name.to_string()))
                .collect()
        };
        Ok(match self.id {
            Id::SingBox | Id::Xray => {
                let executable = format!("{}{exe}", self.id.as_str());
                let mut files = same(&[
                    "LICENSE",
                    "libcronet.dll",
                    "libcronet.so",
                    "geoip.dat",
                    "geosite.dat",
                    "wintun.dll",
                    "LICENSE-Wintun",
                ]);
                files.push((executable.clone(), executable.clone()));
                Layout {
                    prefix: match self.id {
                        Id::SingBox => format!(
                            "{}/",
                            self.filename()
                                .trim_end_matches(".tar.gz")
                                .trim_end_matches(".zip")
                        ),
                        _ => String::new(),
                    },
                    executable,
                    files,
                    dirs: Vec::new(),
                    cabinet: None,
                }
            }
            Id::Zapret2 => {
                let (dir, executable, extra): (&str, &str, &[&str]) = match self.platform.as_str() {
                    "windows-x86_64" => (
                        "windows-x86_64",
                        "winws2.exe",
                        &["cygwin1.dll", "WinDivert.dll", "WinDivert64.sys"],
                    ),
                    "linux-x86_64" => ("linux-x86_64", "nfqws2", &[]),
                    "linux-aarch64" => ("linux-arm64", "nfqws2", &[]),
                    _ => return Err(Error::Unsupported),
                };
                let mut files: Vec<_> = [executable]
                    .iter()
                    .chain(extra)
                    .map(|name| (format!("binaries/{dir}/{name}"), name.to_string()))
                    .collect();
                files.push(("docs/LICENSE.txt".into(), "LICENSE".into()));
                Layout {
                    prefix: format!("zapret2-v{}/", self.version),
                    executable: executable.into(),
                    files,
                    dirs: vec![("lua", "lua", ".lua")],
                    cabinet: None,
                }
            }
            Id::Tpws => Layout {
                prefix: format!("zapret-v{}/", self.version),
                executable: "tpws".into(),
                // One file for both processor types.
                files: vec![
                    ("binaries/mac64/tpws".into(), "tpws".into()),
                    ("docs/LICENSE.txt".into(), "LICENSE".into()),
                ],
                dirs: Vec::new(),
                cabinet: None,
            },
            Id::FlowsealZapret => Layout {
                prefix: format!("zapret-discord-youtube-{}/", self.version),
                // Data only: no program from this archive is ever started.
                executable: "lua/blobs.lua".into(),
                files: Vec::new(),
                dirs: vec![
                    ("bin", "bin", ".bin"),
                    ("lists", "lists", ".txt"),
                    ("lua", "lua", ".lua"),
                ],
                cabinet: None,
            },
            // Reproducible BYDLO builds with a static OpenSSL, on Linux with libcap-ng as well.
            Id::OpenVpn if !windows => Layout {
                prefix: String::new(),
                executable: "openvpn".into(),
                files: same(&[
                    "openvpn",
                    "LICENSE.txt",
                    "LICENSE-OpenSSL",
                    "LICENSE-libcap-ng",
                ]),
                dirs: Vec::new(),
                cabinet: None,
            },
            Id::OpenVpn => {
                // Official MSI, never run: only the console engine, its libraries, tapctl
                // and the signed DCO drivers are taken. No GUI, services or scripts.
                let arch = match self.platform.as_str() {
                    "windows-x86_64" => "x64",
                    "windows-aarch64" => "arm64",
                    _ => return Err(Error::Unsupported),
                };
                const DCO: &str = "1057B5BE_89F7_469C_A3FD_D6662CD1D229";
                let mut files: Vec<(String, String)> = [
                    ("bin.openvpn.exe", "openvpn.exe"),
                    ("libpkcs11_helper_1.dll", "libpkcs11-helper-1.dll"),
                    ("vcruntime140.dll", "vcruntime140.dll"),
                    ("tapctl.exe", "tapctl.exe"),
                    ("license.txt", "LICENSE.txt"),
                ]
                .iter()
                .map(|(from, to)| (from.to_string(), to.to_string()))
                .collect();
                for lib in ["libcrypto", "libssl"] {
                    files.push((format!("{lib}_3_{arch}.dll"), format!("{lib}-3-{arch}.dll")));
                }
                // nx20 targets Windows 10, nx21 Windows 11. The helper picks one by build.
                for (key, inf, dir) in [
                    ("nx20", "ovpndco", "win10"),
                    ("nx21", "ovpndco_nx21", "win11"),
                ] {
                    files.push((
                        format!("{inf}.inf.{DCO}"),
                        format!("dco/{dir}/ovpn-dco.inf"),
                    ));
                    for ext in ["cat", "sys"] {
                        files.push((
                            format!("ovpndco_{key}.{ext}.{DCO}"),
                            format!("dco/{dir}/ovpn-dco.{ext}"),
                        ));
                    }
                }
                Layout {
                    prefix: String::new(),
                    executable: "openvpn.exe".into(),
                    files,
                    dirs: Vec::new(),
                    cabinet: Some("openvpn.cab"),
                }
            }
            // Reproducible BYDLO build of upstream amneziawg-go (ADR-0011), with Wintun on Windows.
            Id::AmneziaWg => {
                let executable = format!("amneziawg-go{exe}");
                let mut files = same(&["LICENSE"]);
                if windows {
                    files.extend(same(&["wintun.dll", "LICENSE-Wintun"]));
                }
                files.push((executable.clone(), executable.clone()));
                Layout {
                    prefix: format!("amneziawg-go-{}-{}/", self.version, self.platform),
                    executable,
                    files,
                    dirs: Vec::new(),
                    cabinet: None,
                }
            }
        })
    }
    fn directory(&self, data: &Path) -> Result<PathBuf, Error> {
        let mut path = data.to_owned();
        for segment in ["components", self.id.as_str(), self.sha256()] {
            path.push(segment);
            reject_link(&path)?;
        }
        Ok(path)
    }
    /// Directory of the installed release, for packages whose data is read in place.
    pub fn root(&self, data: &Path) -> Result<PathBuf, Error> {
        let dir = self.directory(data)?;
        if !dir.is_dir() {
            return Err(Error::Missing);
        }
        Ok(dir.canonicalize()?)
    }
    pub fn resolve(&self, data: &Path, custom: Option<&Path>) -> Result<Binary, Error> {
        let managed;
        let path = if let Some(path) = custom {
            path
        } else {
            managed = under(&self.directory(data)?, &self.layout()?.executable)?;
            &managed
        };
        if !path.is_file() || (custom.is_none() && path.metadata()?.len() == 0) {
            return Err(Error::Missing);
        }
        let path = path.canonicalize()?;
        Ok(if custom.is_some() {
            Binary::Custom(path)
        } else {
            Binary::Managed(path)
        })
    }
    /// The unpacked bundled release, unpacking it from the archive next to the program first.
    /// A custom path is used as is and never verified (ADR-0013).
    pub fn bundled(&self, data: &Path, custom: Option<&Path>) -> Result<Binary, Error> {
        match self.resolve(data, custom) {
            Err(Error::Missing) if custom.is_none() => {
                let bundle = bundle_dir().ok_or(Error::Missing)?;
                self.install_offline(data, &bundle)
            }
            result => result,
        }
    }
    /// Whether the release archive next to the program carries this component.
    pub fn is_bundled(&self) -> bool {
        bundle_dir().is_some_and(|dir| dir.join("components").join(self.filename()).is_file())
    }
    /// Verify and unpack a release archive's copy. A missing archive is [`Error::Missing`].
    pub fn install_offline(&self, data: &Path, bundle: &Path) -> Result<Binary, Error> {
        self.install_file(data, &bundle.join("components").join(self.filename()))
    }
    pub fn install_file(&self, data: &Path, path: &Path) -> Result<Binary, Error> {
        let file = match File::open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::Missing),
            file => file?,
        };
        let mut bytes = Vec::new();
        file.take(self.size() + 1).read_to_end(&mut bytes)?;
        self.install(data, &bytes)
    }
    fn install(&self, data: &Path, bytes: &[u8]) -> Result<Binary, Error> {
        if bytes.len() as u64 != self.size() || sha256_hex(bytes) != self.sha256() {
            return Err(Error::Integrity);
        }
        let _lock = component_lock(data)?;
        let dest = self.directory(data)?;
        let parent = dest.parent().ok_or(Error::Unsupported)?;
        // A previous install can lose its executable even when the digest directory
        // still exists. Build the entire replacement before moving anything aside.
        let binary = match self.resolve(data, None) {
            Err(Error::Missing) => {
                fs::create_dir_all(parent)?;
                let stage = tempfile::tempdir_in(parent)?;
                self.extract(stage.path(), bytes)?;
                publish_release(stage.path(), &dest)?;
                self.resolve(data, None)?
            }
            result => result?,
        };
        self.prune_releases(parent, |path| fs::remove_dir_all(path));
        Ok(binary)
    }

    /// The caller holds the installation lock and has validated the current executable.
    /// A busy directory can be retried on the next install, including the same digest.
    fn prune_releases(&self, root: &Path, mut remove: impl FnMut(&Path) -> io::Result<()>) {
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.len() == 64
                && name.bytes().all(|c| c.is_ascii_hexdigit())
                && !name.eq_ignore_ascii_case(self.sha256())
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
                && reject_link(&entry.path()).is_ok()
            {
                let _ = remove(&entry.path());
            }
        }
    }
    fn extract(&self, dir: &Path, bytes: &[u8]) -> Result<(), Error> {
        let layout = self.layout()?;
        let mut budget = MAX_EXPANDED;
        // Never join an archive-supplied path. Ignore scripts and all unrecognized entries.
        let mut copy = |name: &[u8], regular: bool, reader: &mut dyn Read| -> Result<(), Error> {
            let Some(relative) = name.strip_prefix(layout.prefix.as_bytes()) else {
                return Ok(());
            };
            let Some(file) = destination(&layout, relative) else {
                return Ok(());
            };
            if !regular {
                return Err(Error::Archive);
            }
            let path = under(dir, &file)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create_new(path)?;
            let count = io::copy(&mut reader.take(budget + 1), &mut out)?;
            budget = budget.checked_sub(count).ok_or(Error::Archive)?;
            if count == 0 {
                return Err(Error::Archive);
            }
            #[cfg(unix)]
            if file == layout.executable {
                use std::os::unix::fs::PermissionsExt;
                out.set_permissions(fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        };
        if let Some(stream) = layout.cabinet {
            if !self.filename().ends_with(".msi") {
                return Err(Error::Archive);
            }
            let mut package = msi::Package::open(Cursor::new(bytes)).map_err(|_| Error::Archive)?;
            let mut cabinet = Vec::new();
            package
                .read_stream(stream)
                .map_err(|_| Error::Archive)?
                .take(MAX_EXPANDED)
                .read_to_end(&mut cabinet)?;
            let mut cabinet =
                cab::Cabinet::new(Cursor::new(cabinet)).map_err(|_| Error::Archive)?;
            let names: Vec<String> = cabinet
                .folder_entries()
                .flat_map(|folder| folder.file_entries().map(|file| file.name().to_owned()))
                .filter(|name| destination(&layout, name.as_bytes()).is_some())
                .collect();
            for name in names {
                let mut reader = cabinet.read_file(&name).map_err(|_| Error::Archive)?;
                copy(name.as_bytes(), true, &mut reader)?;
            }
        } else if self.filename().ends_with(".zip") {
            let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::Archive)?;
            for index in 0..zip.len() {
                let mut entry = zip.by_index(index).map_err(|_| Error::Archive)?;
                let name = entry.name_raw().to_vec();
                copy(&name, entry.is_file() && !entry.is_symlink(), &mut entry)?;
            }
        } else {
            let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes).take(MAX_EXPANDED));
            for entry in tar.entries()? {
                let mut entry = entry?;
                let name = entry.path_bytes().into_owned();
                copy(&name, entry.header().entry_type().is_file(), &mut entry)?;
            }
        }
        if !under(dir, &layout.executable)?.is_file() {
            return Err(Error::Archive);
        }
        Ok(())
    }
}

/// Called under the component lock with a verified staging directory and catalog path.
fn publish_release(stage: &Path, dest: &Path) -> Result<(), Error> {
    reject_link(dest)?;
    if !dest.try_exists()? {
        fs::rename(stage, dest)?;
        return Ok(());
    }
    if !dest.is_dir() {
        return Err(Error::Archive);
    }
    let backup = tempfile::tempdir_in(dest.parent().ok_or(Error::Unsupported)?)?;
    let previous = backup.path().join("previous");
    fs::rename(dest, &previous)?;
    if let Err(error) = fs::rename(stage, dest) {
        if let Err(rollback) = fs::rename(&previous, dest) {
            // Never delete the old tree if even rollback failed.
            let _ = backup.keep();
            return Err(rollback.into());
        }
        return Err(error.into());
    }
    Ok(())
}

/// Destination of an archive member below the layout prefix, if it is accepted.
fn destination(layout: &Layout, relative: &[u8]) -> Option<String> {
    let relative = std::str::from_utf8(relative).ok()?;
    if let Some((_, to)) = layout.files.iter().find(|(from, _)| from == relative) {
        return Some(to.clone());
    }
    layout.dirs.iter().find_map(|(from, to, ext)| {
        let name = relative.strip_prefix(from)?.strip_prefix('/')?;
        let plain = !name.is_empty()
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        (plain && name.ends_with(ext)).then(|| format!("{to}/{name}"))
    })
}

/// Join a catalog-defined relative path segment by segment, rejecting links on the way.
fn under(dir: &Path, relative: &str) -> Result<PathBuf, Error> {
    let mut path = dir.to_owned();
    for segment in relative.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::Archive);
        }
        path.push(segment);
        reject_link(&path)?;
    }
    Ok(path)
}
fn reject_link(path: &Path) -> Result<(), Error> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(Error::Archive);
        } // FILE_ATTRIBUTE_REPARSE_POINT
    }
    if metadata.is_symlink() {
        return Err(Error::Archive);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

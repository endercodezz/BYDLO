//! Windows Zapret backend: winws2 from the verified zapret2 package with data from the
//! verified Flowseal package, staged into a fresh private directory for every session.
//! A durable marker records the directory and whether WinDivert existed before, so a
//! helper restart can unload only a driver this helper loaded and remove its files.
use bydlo_runtime::{
    components::{Id, Package},
    safety::{GuardedAction, SafetyPolicy, ensure_process_allows},
    zapret::{Backend, Driver, Firewall, Plan, Platform, Session},
};
use process_wrap::std::{ChildWrapper, CommandWrap};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

const DRIVER: &str = "WinDivert";
const MARKER: &str = "zapret.json";
/// winws2 exits at once on a bad option, a missing file or a driver failure.
const READY: Duration = Duration::from_millis(1500);

/// Call after `windows_tun::open`, which verified the protected installation tree.
pub(super) fn open(policy: SafetyPolicy) -> io::Result<Session<Zapret>> {
    policy
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .map_err(io::Error::other)?;
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
    let backend = Zapret {
        state: dir.join("helper-state"),
        dir,
        staged: None,
        child: None,
    };
    Ok(Session::new(backend, policy))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    dir: String,
    driver_absent: bool,
}

struct Staged {
    dir: PathBuf,
    executable: PathBuf,
    cwd: PathBuf,
}

pub(super) struct Zapret {
    /// Installation directory holding the offline component bundle.
    dir: PathBuf,
    state: PathBuf,
    staged: Option<Staged>,
    child: Option<Box<dyn ChildWrapper>>,
}

fn valid_name(name: &str) -> bool {
    name.strip_prefix("zapret-")
        .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `\??\C:\x` and `\\?\C:\x` both name `c:\x`.
fn plain(path: &Path) -> String {
    let text = path.to_string_lossy().to_ascii_lowercase();
    text.strip_prefix(r"\??\")
        .or_else(|| text.strip_prefix(r"\\?\"))
        .unwrap_or(&text)
        .to_owned()
}

fn driver_exists() -> io::Result<bool> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    match manager.open_service(DRIVER, ServiceAccess::QUERY_STATUS) {
        Ok(_) => Ok(true),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => Ok(false),
        Err(e) => Err(io::Error::other(e)),
    }
}

/// Stop WinDivert only when its image lives in our staged directory. A driver
/// loaded by another program, or replaced since, is left alone.
fn unload_owned(dir: &Path) -> io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::STOP;
    let service = match manager.open_service(DRIVER, access) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            return Ok(());
        }
        Err(e) => return Err(io::Error::other(e)),
    };
    let image = service.query_config().map_err(io::Error::other)?;
    let ours = plain(&dir.canonicalize()?) + "\\";
    if !plain(&image.executable_path).starts_with(&ours) {
        return Ok(());
    }
    let status = service.query_status().map_err(io::Error::other)?;
    if status.current_state != ServiceState::Stopped {
        service.stop().map_err(io::Error::other)?;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match service.query_status() {
            Ok(status) if status.current_state == ServiceState::Stopped => return Ok(()),
            Ok(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Ok(_) => return Err(io::ErrorKind::TimedOut.into()),
            // Marked for deletion by WinDivert itself: gone once stopped.
            Err(_) => return Ok(()),
        }
    }
}

impl Zapret {
    fn marker(&self) -> PathBuf {
        self.state.join(MARKER)
    }

    fn stage(&self, dir: &Path, plan: &Plan) -> io::Result<Staged> {
        let zapret = Package::current(Id::Zapret2).map_err(io::Error::other)?;
        let flowseal = Package::current(Id::FlowsealZapret).map_err(io::Error::other)?;
        let executable = zapret
            .install_offline(dir, &self.dir)
            .map_err(io::Error::other)?
            .path()
            .to_owned();
        flowseal
            .install_offline(dir, &self.dir)
            .map_err(io::Error::other)?;
        let cwd = flowseal.root(dir).map_err(io::Error::other)?;
        for (name, text) in plan.lists() {
            fs::write(join(&cwd, name)?, text)?;
        }
        for name in plan.resources() {
            if !join(&cwd, &name)?.is_file() {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        Ok(Staged {
            dir: dir.to_owned(),
            executable,
            cwd,
        })
    }
}

/// Plan names use `\` and were checked against the reviewed presets.
fn join(root: &Path, name: &str) -> io::Result<PathBuf> {
    let mut path = root.to_owned();
    for segment in name.split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(['/', ':']) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        path.push(segment);
    }
    Ok(path)
}

/// Never follow a link out of the staged directory.
fn remove_tree(dir: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let meta = dir.symlink_metadata()?;
    if meta.file_attributes() & 0x400 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::remove_dir_all(dir)
}

impl Backend for Zapret {
    type Failure = io::Error;

    /// Finish a session that a crashed helper left behind.
    fn recover(&mut self) -> io::Result<()> {
        let bytes = match fs::read(self.marker()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let marker: Marker = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if marker.version != 1 || !valid_name(&marker.dir) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let dir = self.state.join(&marker.dir);
        if dir.exists() {
            if marker.driver_absent {
                unload_owned(&dir)?;
            }
            remove_tree(&dir)?;
        }
        fs::remove_file(self.marker())
    }

    fn platform(&self) -> Platform {
        Platform::Windows
    }

    // SAFETY: the live child owns its handle, and a zero timeout never blocks.
    #[allow(unsafe_code)]
    fn alive(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject,
        };
        let Some(child) = self.child.as_ref().and_then(|c| c.try_inner_child()) else {
            return false;
        };
        (unsafe { WaitForSingleObject(child.as_raw_handle(), 0) }) == WAIT_TIMEOUT
    }

    fn prepare(&mut self, plan: &Plan) -> io::Result<Driver> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        if self.staged.is_some() || self.child.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.recover()?;
        let driver = if driver_exists()? {
            Driver::PreExisting
        } else {
            Driver::Absent
        };
        let name = format!(
            "zapret-{:016x}",
            getrandom::u64().map_err(io::Error::other)?
        );
        let marker = Marker {
            version: 1,
            dir: name.clone(),
            driver_absent: driver == Driver::Absent,
        };
        let dir = self.state.join(&name);
        fs::create_dir_all(&self.state)?;
        fs::create_dir(&dir)?;
        // Durable before the first file lands, so a crash never orphans the directory.
        let bytes = serde_json::to_vec(&marker).map_err(io::Error::other)?;
        bydlo_runtime::storage::atomic(&self.marker(), &bytes).map_err(io::Error::other)?;
        match self.stage(&dir, plan) {
            Ok(staged) => {
                self.staged = Some(staged);
                Ok(driver)
            }
            Err(e) => {
                if remove_tree(&dir).is_ok() {
                    let _ = fs::remove_file(self.marker());
                }
                Err(e)
            }
        }
    }

    fn spawn(&mut self, plan: &Plan) -> io::Result<()> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let staged = self.staged.as_ref().ok_or(io::ErrorKind::NotFound)?;
        if staged.executable.file_name() != Some(plan.executable().as_ref()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut cmd = CommandWrap::with_new(&staged.executable, |c| {
            // Flowseal blobs.lua would otherwise prefer a caller-controlled EXEDIR.
            c.args(&plan.args)
                .current_dir(&staged.cwd)
                .env_remove("EXEDIR")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        });
        crate::windows_process::hide(&mut cmd);
        let child = self.child.insert(cmd.spawn()?);
        let deadline = Instant::now() + READY;
        while Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    fn install_table(&mut self, _: &Firewall) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn remove_owned_table(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn stop_child(&mut self) -> io::Result<()> {
        let Some(child) = self.child.as_mut() else {
            return Ok(());
        };
        if child.try_wait()?.is_none() {
            child.start_kill()?;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        self.child = None;
        Ok(())
    }

    fn unload_owned_driver(&mut self) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        match &self.staged {
            Some(staged) => unload_owned(&staged.dir),
            None => Ok(()),
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        if self.child.is_some() {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        if let Some(staged) = &self.staged
            && staged.dir.exists()
        {
            remove_tree(&staged.dir)?;
        }
        self.staged = None;
        match fs::remove_file(self.marker()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_names_and_paths_stay_inside_the_session() {
        assert!(valid_name("zapret-0123456789abcdef"));
        for bad in [
            "zapret-..",
            "zapret-0123",
            "../zapret-0123456789abcdef",
            "x",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        let root = Path::new(r"C:\root");
        assert_eq!(
            join(root, r"lists\list-general.txt").unwrap(),
            root.join("lists").join("list-general.txt")
        );
        for bad in [r"..\x", r"lists\..\x", r"C:\x", r"lists\a/b", r"lists\", ""] {
            assert!(join(root, bad).is_err(), "{bad}");
        }
        assert_eq!(plain(Path::new(r"\??\C:\A\B.sys")), r"c:\a\b.sys");
        assert_eq!(plain(Path::new(r"\\?\C:\A")), r"c:\a");
    }

    #[test]
    fn recovery_ignores_a_marker_outside_the_state_directory() {
        let state = tempfile::tempdir().unwrap();
        let outside = state.path().join("keep");
        fs::create_dir(&outside).unwrap();
        let marker = Marker {
            version: 1,
            dir: "../keep".into(),
            driver_absent: false,
        };
        fs::write(
            state.path().join(MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        let mut backend = Zapret {
            dir: state.path().to_owned(),
            state: state.path().to_owned(),
            staged: None,
            child: None,
        };
        assert!(backend.recover().is_err());
        assert!(outside.exists());
        assert!(state.path().join(MARKER).exists());
    }

    #[test]
    fn recovery_removes_a_crashed_session_without_a_driver_record() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("zapret-0123456789abcdef");
        fs::create_dir_all(dir.join("lists")).unwrap();
        fs::write(dir.join("lists").join("a.txt"), "x").unwrap();
        let marker = Marker {
            version: 1,
            dir: "zapret-0123456789abcdef".into(),
            driver_absent: false,
        };
        fs::write(
            state.path().join(MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        let mut backend = Zapret {
            dir: state.path().to_owned(),
            state: state.path().to_owned(),
            staged: None,
            child: None,
        };
        backend.recover().unwrap();
        assert!(!dir.exists());
        assert!(!state.path().join(MARKER).exists());
        backend.recover().unwrap();
    }
}

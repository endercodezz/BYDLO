//! A socket next to the lock. Only the owner of the directory can connect to it.
use std::{
    fs, io,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
};

pub(super) const SOCKET: &str = "instance.sock";

#[derive(Debug)]
pub(super) struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Listener {
    /// The caller holds the lock, so a file with this name is left from a crash.
    pub(super) fn open(data: &Path) -> io::Result<Self> {
        let path = data.join(SOCKET);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => (),
        }
        let socket = UnixListener::bind(&path)?;
        let listener = Self { socket, path };
        fs::set_permissions(&listener.path, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    /// The thread sleeps in `accept` until the process ends.
    pub(super) fn run(&self, show: impl Fn() + Send + 'static) {
        let Ok(socket) = self.socket.try_clone() else {
            return;
        };
        std::thread::spawn(move || {
            while socket.accept().is_ok() {
                show();
            }
        });
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// The connection is the whole message. It waits in the queue of a starting application.
pub(super) fn send(data: &Path) -> io::Result<()> {
    UnixStream::connect(data.join(SOCKET)).map(drop)
}

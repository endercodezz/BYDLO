//! One running application for a data directory (#905). The lock belongs to the open file, so
//! the system releases it after a crash too. A later start asks the owner to show its window.
use std::{
    fs::{self, File, TryLockError},
    io,
    path::Path,
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
mod reopen;
#[cfg(unix)]
#[path = "instance/unix.rs"]
mod signal;
#[cfg(windows)]
#[path = "instance/windows.rs"]
mod signal;
#[cfg(target_os = "macos")]
pub use reopen::Reopen;

#[derive(Debug)]
pub enum Claim {
    /// Nobody else uses the directory. Keep the value until the process ends.
    First(Instance),
    /// The running application was asked to show its window.
    Shown,
    /// Another application uses the directory and does not answer.
    Silent,
}

/// `wait` covers an application that is closing: it no longer answers but still holds the lock.
pub fn claim(data: &Path, wait: Duration) -> io::Result<Claim> {
    fs::create_dir_all(data)?;
    // Other spellings of the path are the same directory.
    let data = data.canonicalize()?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(data.join("instance.lock"))?;
    let end = Instant::now() + wait;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                return Ok(Claim::First(Instance {
                    // Without it a second start only finds out that this one runs.
                    listener: signal::Listener::open(&data).ok(),
                    _lock: lock,
                }));
            }
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) => (),
        }
        if signal::send(&data).is_ok() {
            return Ok(Claim::Shown);
        }
        if Instant::now() >= end {
            return Ok(Claim::Silent);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[derive(Debug)]
pub struct Instance {
    listener: Option<signal::Listener>,
    _lock: File,
}

impl Instance {
    /// Calls `show` from another thread for every later start, also for those that came first.
    pub fn on_show(&self, show: impl Fn() + Send + 'static) {
        if let Some(listener) = &self.listener {
            listener.run(show);
        }
    }

    /// Later starts wait for the end of this process instead of asking it for a window.
    pub fn stop_answering(&mut self) {
        self.listener = None;
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // Before the lock: the next owner opens its own listener.
        self.stop_answering();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const NOW: Duration = Duration::ZERO;
    const SOON: Duration = Duration::from_secs(10);

    fn first(data: &Path) -> Instance {
        match claim(data, NOW).unwrap() {
            Claim::First(instance) => instance,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_second_start_shows_the_window_of_the_first() {
        let dir = tempfile::tempdir().unwrap();
        // The directory appears with the first start.
        let data = dir.path().join("Данные");
        let running = first(&data);
        // The window is not ready yet, and the request is kept.
        assert!(matches!(claim(&data, NOW).unwrap(), Claim::Shown));
        let (tx, shown) = mpsc::channel();
        running.on_show(move || {
            let _ = tx.send(());
        });
        shown.recv_timeout(SOON).unwrap();
        let same = data.join("..").join("Данные");
        assert!(matches!(claim(&same, NOW).unwrap(), Claim::Shown));
        shown.recv_timeout(SOON).unwrap();
        assert!(shown.try_recv().is_err());
    }

    #[test]
    fn directories_are_independent() {
        let [a, b] = [(); 2].map(|()| tempfile::tempdir().unwrap());
        let _a = first(a.path());
        let _b = first(b.path());
    }

    #[test]
    fn a_closing_application_is_awaited_and_then_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let mut running = first(dir.path());
        running.on_show(|| panic!("the window is closed"));
        running.stop_answering();
        // The Windows listener ends on its own thread.
        let start = Instant::now();
        loop {
            match claim(dir.path(), NOW).unwrap() {
                Claim::Silent => break,
                other if start.elapsed() > SOON => panic!("{other:?}"),
                _ => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        let path = dir.path().to_owned();
        let next = std::thread::spawn(move || claim(&path, SOON).unwrap());
        std::thread::sleep(Duration::from_millis(200));
        drop(running);
        assert!(matches!(next.join().unwrap(), Claim::First(_)));
    }

    /// The system closes the files of a crashed process, but nobody removes them.
    #[test]
    fn files_of_a_crashed_application_do_not_block_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("instance.lock"), "").unwrap();
        #[cfg(unix)]
        drop(std::os::unix::net::UnixListener::bind(dir.path().join(signal::SOCKET)).unwrap());
        let running = first(dir.path());
        assert!(matches!(claim(dir.path(), NOW).unwrap(), Claim::Shown));
        drop(running);
        drop(first(dir.path()));
    }
}

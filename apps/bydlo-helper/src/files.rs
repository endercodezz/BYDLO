//! Directories with the unpacked engine of one session. Their owner removes them, but not after
//! a crash or a power loss. The next start of the service finds them by name (#903).
use std::{fs, io, path::Path};

const PREFIX: &str = "session-";
/// Directories of versions before the prefix: the default name of the `tempfile` crate.
const OLD_PREFIX: &str = ".tmp";

/// A fresh directory below the protected state directory of the service.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub fn session_dir(state: &Path) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix(PREFIX).tempdir_in(state)
}

fn ours(name: &str) -> bool {
    [PREFIX, OLD_PREFIX].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|id| id.len() == 6 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
    })
}

/// Remove the directories of interrupted sessions. Only under the session lock: then no
/// directory is in use. Links and other files stay, and a failure never stops the service.
pub(crate) fn sweep(state: &Path) {
    let Ok(entries) = fs::read_dir(state) else {
        return;
    };
    for entry in entries.flatten() {
        // The type of the entry itself. A link or a junction is not a directory here.
        let directory = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if directory
            && entry.file_name().to_str().is_some_and(ours)
            && let Err(error) = fs::remove_dir_all(entry.path())
        {
            eprintln!(
                "bydlo-helper: cannot remove the files of an interrupted session: {:?}",
                error.kind()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_directories_of_interrupted_sessions_are_removed() {
        let state = tempfile::tempdir().unwrap();
        let path = |name: &str| state.path().join(name);
        let interrupted = session_dir(state.path()).unwrap().keep();
        fs::create_dir(interrupted.join("engine")).unwrap();
        fs::write(interrupted.join("engine/bydlo.ovpn"), "fake-key").unwrap();
        fs::create_dir(path(".tmpAbC123")).unwrap();

        let foreign = [
            "session-",
            "session-../abc",
            "session-abcdefg",
            "zapret-0123456789abcdef",
            "tun-0123456789abcdef",
            ".tmp",
        ];
        for name in foreign {
            assert!(!ours(name), "{name}");
        }
        for name in ["zapret-0123456789abcdef", "session-abcdefg", ".tmp"] {
            fs::create_dir(path(name)).unwrap();
        }
        fs::write(path("session-abcdef"), "a file").unwrap();
        fs::write(path("rollback.json"), "{}").unwrap();
        #[cfg(unix)]
        {
            fs::create_dir(path("target")).unwrap();
            fs::write(path("target/kept"), "").unwrap();
            std::os::unix::fs::symlink(path("target"), path("session-ffffff")).unwrap();
        }

        sweep(state.path());
        assert!(!interrupted.exists() && !path(".tmpAbC123").exists());
        for name in [
            "zapret-0123456789abcdef",
            "session-abcdefg",
            ".tmp",
            "session-abcdef",
            "rollback.json",
        ] {
            assert!(path(name).exists(), "{name}");
        }
        #[cfg(unix)]
        assert!(path("target/kept").exists() && path("session-ffffff").is_symlink());
        sweep(&path("missing"));
    }
}

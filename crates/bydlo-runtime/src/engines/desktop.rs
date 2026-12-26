use super::*;
use bydlo_core::redaction::engine_event;
use process_wrap::tokio::*;
use std::process::Stdio;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::sleep,
};

pub(super) struct Desktop;
pub(super) struct Tree {
    child: Box<dyn ChildWrapper>,
    readers: Vec<JoinHandle<()>>,
    reaped: bool,
}
impl Drop for Tree {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.start_kill();
        }
        for reader in &self.readers {
            reader.abort();
        }
    }
}
impl Tree {
    fn spawn(path: &Path, args: &[&str]) -> Result<Self, Error> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        #[cfg(windows)]
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(Error::Process);
        }
        let mut cmd = CommandWrap::with_new(path, |cmd| {
            cmd.args(args)
                .env_remove("XRAY_LOCATION_CONFDIR")
                .env_remove("xray.location.confdir")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(dir) = path.parent() {
                cmd.current_dir(dir);
            }
        });
        cmd.wrap(KillOnDrop);
        #[cfg(windows)]
        cmd.wrap(CreationFlags(
            windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
        ))
        .wrap(JobObject);
        #[cfg(unix)]
        cmd.wrap(ProcessGroup::leader());
        Ok(Self {
            child: cmd.spawn().map_err(|_| Error::Process)?,
            readers: vec![],
            reaped: false,
        })
    }
    async fn version(plan: &Plan) -> Result<(), Error> {
        // A file that is not a program cannot name its version either.
        let mut tree =
            Self::spawn(plan.binary.path(), &["version"]).map_err(|error| match error {
                Error::Process => Error::Version,
                error => error,
            })?;
        tree.child.stdin().take();
        let mut output = Vec::new();
        tree.child
            .stdout()
            .take()
            .ok_or(Error::Process)?
            .take(8193)
            .read_to_end(&mut output)
            .await
            .map_err(|_| Error::Version)?;
        if output.len() > 8192 || !valid_version(&plan.component, &output) {
            return Err(Error::Version);
        }
        tree.wait().await?;
        let _ = tree.child.start_kill();
        let status = tree.child.wait().await.map_err(|_| Error::Process)?;
        tree.reaped = true;
        if !status.success() {
            return Err(Error::Version);
        }
        Ok(())
    }
    // A job can still have descendants after the listener has died. Observe
    // the leader separately. On Unix keep it waitable until killpg so its
    // process group ID cannot be recycled before we signal the group.
    fn exited(&mut self) -> Result<bool, Error> {
        #[cfg(unix)]
        {
            use rustix::process::{Pid, WaitId, WaitIdOptions as Flags, waitid};
            let id = self
                .child
                .id()
                .and_then(|id| Pid::from_raw(id as i32))
                .ok_or(Error::Process)?;
            waitid(
                WaitId::Pid(id),
                Flags::EXITED | Flags::NOHANG | Flags::NOWAIT,
            )
            .map(|status| status.is_some())
            .map_err(|_| Error::Process)
        }
        #[cfg(windows)]
        {
            self.child
                .inner_mut()
                .try_wait()
                .map(|status| status.is_some())
                .map_err(|_| Error::Process)
        }
    }
    async fn ready(&mut self, port: NonZeroU16) -> Result<(), Error> {
        loop {
            if self.exited()? {
                return Err(Error::Exited);
            }
            if let Ok(mut stream) =
                TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port.get())).await
            {
                // Local SOCKS5 method negotiation only. Never issue a CONNECT request.
                stream
                    .write_all(&[5, 1, 0])
                    .await
                    .map_err(|_| Error::Process)?;
                let mut reply = [0; 2];
                stream
                    .read_exact(&mut reply)
                    .await
                    .map_err(|_| Error::Process)?;
                if reply != [5, 0] {
                    return Err(Error::Process);
                }
                return Ok(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}
fn valid_version(component: &Component, bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let prefix = match component.engine() {
        Kind::SingBox => "sing-box version ",
        Kind::Xray => "Xray ",
    };
    text.strip_prefix(prefix)
        .and_then(|v| v.split_ascii_whitespace().next())
        == Some(component.package().version())
}
fn arguments(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::SingBox => &["run", "-c", "stdin"],
        Kind::Xray => &["run", "-format", "json", "-config", "stdin:"],
    }
}
impl Runner for Desktop {
    type Child = Tree;
    async fn launch(&mut self, plan: Plan, logs: broadcast::Sender<Event>) -> Result<Tree, Error> {
        let Mode::Proxy(port) = plan.mode else {
            return Err(Error::HelperRequired);
        };
        Tree::version(&plan).await?;
        // Avoid mistaking an already running listener for our own proxy.
        drop(
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port.get()))
                .await
                .map_err(|_| Error::PortUnavailable)?,
        );
        let mut tree = Tree::spawn(plan.binary.path(), arguments(plan.component.engine()))?;
        let stdout = tree.child.stdout().take().ok_or(Error::Process)?;
        let stderr = tree.child.stderr().take().ok_or(Error::Process)?;
        tree.readers.push(tokio::spawn(drain(stdout, logs.clone())));
        tree.readers.push(tokio::spawn(drain(stderr, logs)));
        let mut input = tree.child.stdin().take().ok_or(Error::Process)?;
        input
            .write_all(plan.config.expose().as_bytes())
            .await
            .map_err(|_| Error::Process)?;
        drop(input);
        tree.ready(port).await?;
        Ok(tree)
    }
}
impl Process for Tree {
    async fn wait(&mut self) -> Result<(), Error> {
        // Do not reap the process group leader until stop_tree. SIGCHLD only says that some
        // child changed. Subscribe first: an exit between the check and `recv` is kept.
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut children = signal(SignalKind::child()).map_err(|_| Error::Process)?;
            while !self.exited()? {
                children.recv().await.ok_or(Error::Process)?;
            }
            Ok(())
        }
        // The leader only. The job wrapper would also wait for its descendants.
        #[cfg(windows)]
        {
            let leader = self.child.inner_mut();
            leader.wait().await.map(drop).map_err(|_| Error::Process)
        }
    }
    async fn stop_tree(&mut self) -> Result<(), Error> {
        if self.child.start_kill().is_err() && !self.exited()? {
            return Err(Error::Process);
        }
        self.child.wait().await.map_err(|_| Error::Process)?;
        self.reaped = true;
        Ok(())
    }
}

/// Bound memory even for binary output or a stream without newlines.
async fn drain(mut input: impl AsyncRead + Unpin, logs: broadcast::Sender<Event>) {
    let mut chunk = [0; 4096];
    let mut line = Vec::new();
    let mut overflow = false;
    while let Ok(n) = input.read(&mut chunk).await {
        for &byte in &chunk[..n] {
            if byte == b'\n' {
                let _ = logs.send(if overflow {
                    Event::Redacted
                } else {
                    engine_event(&String::from_utf8_lossy(&line), &[])
                });
                line.clear();
                overflow = false;
            } else if line.len() < 4096 {
                line.push(byte)
            } else {
                overflow = true
            }
        }
        if n == 0 {
            if overflow || !line.is_empty() {
                let _ = logs.send(Event::Redacted);
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adapters_match_exact_versions_and_never_put_credentials_in_arguments() {
        for (kind, version, args) in [
            (
                Kind::SingBox,
                "sing-box version 1.14.9\n",
                &["run", "-c", "stdin"][..],
            ),
            (
                Kind::Xray,
                "Xray 26.11.9 (Xray, Penetrates Everything.)",
                &["run", "-format", "json", "-config", "stdin:"][..],
            ),
        ] {
            let component = Component::current(kind).unwrap();
            assert!(valid_version(&component, version.as_bytes()));
            assert!(!valid_version(
                &component,
                version.replace(".9", ".90").as_bytes()
            ));
            assert_eq!(arguments(kind), args);
        }
    }
    #[tokio::test]
    async fn output_is_bounded_and_redacted() {
        let (tx, mut rx) = broadcast::channel(8);
        let raw = format!(
            "WARN password\n{}\nconnected\nopaque-secret",
            "x".repeat(9000)
        );
        drain(raw.as_bytes(), tx).await;
        for expected in [
            Event::Warning,
            Event::Redacted,
            Event::Connected,
            Event::Redacted,
        ] {
            assert_eq!(rx.try_recv().unwrap(), expected)
        }
    }
}

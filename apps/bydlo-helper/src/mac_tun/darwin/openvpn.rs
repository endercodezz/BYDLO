use super::{Net, Session, command, peer};
use bydlo_core::profile::Secret;
use bydlo_helper::{
    cancel, failure,
    openvpn::{management, monitor},
};
use bydlo_ipc::limits;
use std::{
    io::{self, BufReader, ErrorKind, Write},
    os::unix::net::{UnixListener, UnixStream},
    process::Command,
    sync::mpsc,
    time::{Duration, Instant},
};

fn accept(s: &mut Session, listener: UnixListener) -> io::Result<UnixStream> {
    let deadline = Instant::now() + limits::CONTROL_CHANNEL;
    listener.set_nonblocking(true)?;
    while s.running() {
        cancel::check()?;
        match listener.accept() {
            Ok((socket, _)) => {
                let child = s.child.as_ref().ok_or(ErrorKind::BrokenPipe)?;
                if peer(&socket)? != child.id() {
                    return Err(ErrorKind::PermissionDenied.into());
                }
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e),
        }
    }
    Err(ErrorKind::BrokenPipe.into())
}

pub(super) fn start(s: &mut Session, cmd: &mut Command, config: Secret<String>) -> io::Result<Net> {
    // The parent is root-only. A management-client exits if its helper disappears.
    let path = s.dir.join("management.sock");
    let listener = UnixListener::bind(&path)?;
    let full = !config
        .expose()
        .lines()
        .take_while(|line| !line.starts_with('<'))
        .any(|line| line == "route-nopull");
    cmd.args([
        "--config",
        "stdin",
        "--dev-node",
        &s.link,
        "--ifconfig-noexec",
        "--route-noexec",
        "--script-security",
        "0",
        "--management",
    ])
    .arg(path)
    .args([
        "unix",
        "--management-client",
        "--management-hold",
        "--management-up-down",
        "--auth-retry",
        "none",
    ]);
    s.launch(cmd)?;
    let mut pipe = s
        .child
        .as_mut()
        .and_then(|c| c.stdin.take())
        .ok_or(ErrorKind::BrokenPipe)?;
    pipe.write_all(config.expose().as_bytes())?;
    drop(pipe);
    let mut socket = accept(s, listener)?;
    socket.write_all(b"state on\nhold release\n")?;
    let (tx, rx) = mpsc::sync_channel(1);
    s.control = Some(std::thread::Builder::new().spawn(move || {
        let mut input = BufReader::new(socket);
        let result = management(&mut input, full);
        let connected = result.is_ok();
        if tx.send(result).is_ok() && connected {
            monitor(input);
        }
    })?);
    let plan = failure::connected(cancel::receive(&rx, limits::OPENVPN_CONNECT).flatten())?;
    let net = super::super::openvpn_net(&plan, &s.link)?;
    for prefix in plan.addresses {
        if !s.running() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let addr = prefix.to_string();
        if prefix.ip.is_ipv4() {
            command(
                "/sbin/ifconfig",
                &[&s.link, "inet", &addr, &prefix.ip.to_string(), "alias"],
            )?;
        } else {
            command("/sbin/ifconfig", &[&s.link, "inet6", &addr, "alias"])?;
        }
    }
    let mtu = plan.mtu.ok_or(ErrorKind::InvalidData)?;
    command("/sbin/ifconfig", &[&s.link, "mtu", &mtu.to_string(), "up"])?;
    Ok(net)
}

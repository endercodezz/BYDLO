//! Darwin upstream creates an anonymous utun and reports UTUN_OPT_IFNAME through
//! WG_TUN_NAME_FILE. Never guess which of the host's interfaces it owns.
use super::{Net, Session};
use bydlo_core::{generate, profile::Secret, tunnel_import};
use bydlo_helper::{
    awg::{read_set_reply, set_request},
    cancel,
};
use std::{
    fs,
    io::{self, ErrorKind, Read, Write},
    net::IpAddr,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

// Pinned by the Darwin-only linker flag in components/amneziawg-go/build.py.
const UAPI: &str = "/private/var/run/bydlo-awg";
const TIMEOUT: Duration = Duration::from_secs(3);

fn valid_link(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|s| s.parse::<u32>().is_ok_and(|n| n.to_string() == s))
}

fn check_directory(dir: &Path, mask: u32) -> io::Result<()> {
    let m = dir.symlink_metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & mask != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

// Only after the daemon has stopped. A different client's sockets are outside
// this private namespace. Never recurse and never follow a link.
pub(super) fn cleanup() -> io::Result<()> {
    let dir = Path::new(UAPI);
    check_directory(Path::new("/private/var/run"), 0o022)?;
    match check_directory(dir, 0o077) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        result => result?,
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let m = path.symlink_metadata()?;
        if !path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".sock"))
            .is_some_and(valid_link)
            || !m.file_type().is_socket()
            || m.uid() != 0
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        fs::remove_file(path)?;
    }
    fs::remove_dir(dir)
}

fn set(
    mut socket: impl Read + Write,
    expected: u32,
    actual: u32,
    body: &Secret<String>,
) -> io::Result<()> {
    if actual != expected {
        return Err(ErrorKind::PermissionDenied.into());
    }
    socket.write_all(set_request(body).expose().as_bytes())?;
    read_set_reply(socket)
}

fn connect(s: &mut Session, file: &Path, body: &Secret<String>) -> io::Result<()> {
    let child = s.child.as_mut().ok_or(ErrorKind::NotConnected)?;
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        cancel::check()?;
        if child.try_wait()?.is_some() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        match fs::read_to_string(file) {
            Ok(name) if name.ends_with('\n') => {
                let name = &name[..name.len() - 1];
                if !valid_link(name) {
                    return Err(ErrorKind::InvalidData.into());
                }
                let path = Path::new(UAPI).join(format!("{name}.sock"));
                match UnixStream::connect(path) {
                    Ok(socket) => {
                        socket.set_read_timeout(Some(TIMEOUT))?;
                        socket.set_write_timeout(Some(TIMEOUT))?;
                        let pid = super::peer(&socket)?;
                        set(socket, child.id(), pid, body)?;
                        s.link = name.to_owned();
                        return Ok(());
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::NotFound | ErrorKind::ConnectionRefused
                        ) => {}
                    Err(e) => return Err(e),
                }
            }
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(ErrorKind::TimedOut.into())
}

pub(super) fn plan(input: &Secret<String>) -> io::Result<generate::AmneziaWg> {
    let wg = tunnel_import::wireguard(input.expose()).map_err(|_| ErrorKind::InvalidData)?;
    let device = generate::amneziawg(&wg).map_err(|_| ErrorKind::InvalidData)?;
    if device.addresses.is_empty() || device.endpoints.is_empty() || device.routes.is_empty() {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(device)
}

fn network(device: &generate::AmneziaWg) -> Net {
    Net {
        routes: device.routes.iter().map(|p| (p.ip, p.bits)).collect(),
        exclude: device.endpoints.iter().map(|p| p.ip()).collect(),
        dns: device.dns.clone(),
    }
}

pub(super) fn start(s: &mut Session, cmd: &mut Command, input: Secret<String>) -> io::Result<Net> {
    let device = plan(&input)?;
    let net = network(&device);
    net.prefixes()?;
    check_directory(Path::new("/private/var/run"), 0o022)?;
    let runtime = s.dir.join("awg");
    fs::create_dir(&runtime)?;
    fs::DirBuilder::new().mode(0o700).create(UAPI)?;
    let file = runtime.join("utun-name");
    cmd.env("WG_TUN_NAME_FILE", &file)
        .args(["-f", "utun"])
        .stdin(std::process::Stdio::null());
    s.launch(cmd)?;
    connect(s, &file, &device.uapi)?;
    for prefix in &device.addresses {
        if !s.running() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let addr = prefix.to_string();
        let host = prefix.ip.to_string();
        match prefix.ip {
            IpAddr::V4(_) => {
                super::command("/sbin/ifconfig", &[&s.link, "inet", &addr, &host, "alias"])?
            }
            IpAddr::V6(_) => super::command("/sbin/ifconfig", &[&s.link, "inet6", &addr, "alias"])?,
        };
    }
    let mtu = device.mtu.unwrap_or(1420).to_string();
    super::command("/sbin/ifconfig", &[&s.link, "mtu", &mtu, "up"])?;
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_kernel_interface_names_are_used() {
        assert!(valid_link("utun12"));
        for bad in ["utun", "utun+2", "utun03", "../utun4", "en0", "utun0\n"] {
            assert!(!valid_link(bad));
        }
    }

    struct Stream {
        request: Vec<u8>,
        reply: &'static [u8],
    }
    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buf)
        }
    }
    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.request.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_expected_pid_receives_keys_and_uapi_must_acknowledge() {
        let body = Secret::new("jc=4\n".into());
        let mut fake = Stream {
            request: Vec::new(),
            reply: b"errno=0\n\n",
        };
        assert!(set(&mut fake, 12, 13, &body).is_err());
        assert!(fake.request.is_empty());
        set(&mut fake, 12, 12, &body).unwrap();
        assert_eq!(fake.request, b"set=1\njc=4\n\n");
        for bad in [b"errno=1\n\n".as_slice(), b"errno=0\n"] {
            fake.reply = bad;
            assert!(set(&mut fake, 12, 12, &body).is_err());
        }
    }

    #[test]
    fn pins_each_peer_and_preserves_split_routes_and_dns() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let input = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.1.0.2/32,fd00::2/128\nDNS=10.1.0.1\nJc=4\n[Peer]\nPublicKey={key}\nEndpoint=203.0.113.1:51820\nAllowedIPs=0.0.0.0/0,fd00::/8\n"
        );
        let device = plan(&Secret::new(input.clone())).unwrap();
        assert!(device.uapi.expose().contains("jc=4\n"));
        assert_eq!(device.addresses.len(), 2);
        let net = network(&device);
        assert_eq!(net.dns, [IpAddr::from([10, 1, 0, 1])]);
        assert_eq!(net.exclude, [IpAddr::from([203, 0, 113, 1])]);
        assert_eq!(net.prefixes().unwrap().len(), 33);
        assert!(plan(&Secret::new(format!("{input}PostUp=x\n"))).is_err());
    }
}

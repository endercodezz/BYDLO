//! Reverse management channel. Only the helper chooses the endpoint and commands.
use bydlo_helper::{cancel, openvpn::monitor};
use process_wrap::std::ChildWrapper;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::mpsc,
    thread::JoinHandle,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{GetTcpTable2, MIB_TCP_STATE_ESTAB, MIB_TCPROW2},
};

fn matches_peer(row: &MIB_TCPROW2, pid: u32, peer: u16, local: u16) -> bool {
    let addr = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    row.dwOwningPid == pid
        && row.dwState == MIB_TCP_STATE_ESTAB as u32
        && row.dwLocalAddr == addr
        && row.dwRemoteAddr == addr
        && row.dwLocalPort as u16 == peer.to_be()
        && row.dwRemotePort as u16 == local.to_be()
}

/// A loopback port alone does not identify our child. Check the client side of the
/// established connection while the process handle and accepted socket are both live.
#[allow(unsafe_code)]
fn owned_by(pid: u32, peer: u16, local: u16) -> io::Result<bool> {
    let mut size = 0;
    for _ in 0..4 {
        let mut words = vec![0u32; (size as usize).div_ceil(4)];
        let ptr = if words.is_empty() {
            std::ptr::null_mut()
        } else {
            words.as_mut_ptr().cast()
        };
        // SAFETY: null sizing query or a DWORD-aligned buffer of at least size bytes.
        match unsafe { GetTcpTable2(ptr, &mut size, 0) } {
            ERROR_INSUFFICIENT_BUFFER => continue,
            ERROR_SUCCESS => {
                let (count, data) = words.split_first().ok_or(io::ErrorKind::InvalidData)?;
                // SAFETY: MIB_TCPTABLE2 has a DWORD count followed by DWORD-aligned
                // rows of integer fields. Stay within the initialized allocation.
                let (prefix, rows, _) = unsafe { data.align_to::<MIB_TCPROW2>() };
                if !prefix.is_empty() || *count as usize > rows.len() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(rows[..*count as usize]
                    .iter()
                    .any(|r| matches_peer(r, pid, peer, local)));
            }
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

pub(super) fn accept(
    listener: TcpListener,
    child: &mut dyn ChildWrapper,
    deadline: Instant,
) -> io::Result<TcpStream> {
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    while Instant::now() < deadline {
        cancel::check()?;
        if child.try_wait()?.is_some() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match listener.accept() {
            Ok((socket, peer)) => {
                if peer.ip() == Ipv4Addr::LOCALHOST && owned_by(child.id(), peer.port(), port)? {
                    socket.set_nonblocking(false)?;
                    socket.set_write_timeout(Some(Duration::from_millis(500)))?;
                    return Ok(socket);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// Returns the thread that follows the state for the rest of the session.
pub(super) fn connect(mut socket: &TcpStream, deadline: Instant) -> io::Result<JoinHandle<()>> {
    // Subscribe before releasing the initial hold.
    socket.write_all(b"state on\nhold off\nhold release\n")?;
    let (rx, follower) = follow(BufReader::new(socket.try_clone()?))?;
    cancel::receive(&rx, deadline.saturating_duration_since(Instant::now()))??;
    Ok(follower)
}

type Ready = mpsc::Receiver<io::Result<()>>;

/// Reports the first connection and then reads on until the tunnel changes. As on Linux and
/// macOS, a reconnection ends the session, and the app starts the next one with a clean state.
fn follow(mut input: impl BufRead + Send + 'static) -> io::Result<(Ready, JoinHandle<()>)> {
    let (tx, rx) = mpsc::sync_channel(1);
    let follower = std::thread::Builder::new().spawn(move || {
        let result = wait_ready(&mut input);
        let ready = result.is_ok();
        if tx.send(result).is_ok() && ready {
            monitor(input);
        }
    })?;
    Ok((rx, follower))
}

fn wait_ready(input: &mut impl BufRead) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.by_ref().take(8192).read_until(b'\n', &mut line)? == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let line = line.strip_suffix(b"\n").ok_or(io::ErrorKind::InvalidData)?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b">PASSWORD:")
            || line.starts_with(b">FATAL:")
            || line.starts_with(b"ERROR:")
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(state) = line.strip_prefix(b">STATE:") {
            let mut fields = state.split(|b| *b == b',');
            let timestamp = fields.next().unwrap_or_default();
            if timestamp.is_empty() || !timestamp.iter().all(u8::is_ascii_digit) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            match (fields.next(), fields.next()) {
                (Some(b"CONNECTED"), Some(b"SUCCESS")) => return Ok(()),
                (Some(b"EXITING"), _) | (Some(b"RECONNECTING"), Some(b"auth-failure")) => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_child_on_the_exact_loopback_connection_is_trusted() {
        let addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let mut row = MIB_TCPROW2 {
            dwLocalAddr: addr,
            dwRemoteAddr: addr,
            dwLocalPort: u32::from(12345u16.to_be()),
            dwRemotePort: u32::from(54321u16.to_be()),
            dwOwningPid: 42,
            dwState: MIB_TCP_STATE_ESTAB as u32,
            ..Default::default()
        };
        assert!(matches_peer(&row, 42, 12345, 54321));
        assert!(!matches_peer(&row, 41, 12345, 54321));
        assert!(!matches_peer(&row, 42, 54321, 12345));
        row.dwRemoteAddr = 0;
        assert!(!matches_peer(&row, 42, 12345, 54321));
        row.dwRemoteAddr = addr;
        row.dwState = 0;
        assert!(!matches_peer(&row, 42, 12345, 54321));
    }

    #[test]
    fn only_a_complete_success_event_marks_the_session_ready() {
        let transcript = b">INFO:hello\r\n>STATE:1,WAIT,,,,\r\n>STATE:2,CONNECTED,SUCCESS,,,,\r\n";
        wait_ready(&mut BufReader::with_capacity(2, &transcript[..])).unwrap();
        for msg in [
            "Initialization Sequence Completed\n",
            ">LOG:1,I,>STATE:1,CONNECTED,SUCCESS,\n",
            ">STATE:1,CONNECTED,SUCCESSFUL,\n",
            ">STATE:1,CONNECTED,SUCCESS",
            ">STATE:,CONNECTED,SUCCESS,\n",
        ] {
            assert!(wait_ready(&mut msg.as_bytes()).is_err());
        }
        assert_eq!(
            wait_ready(&mut &vec![b'x'; 8192][..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_reconnection_ends_the_session_and_notifications_do_not() {
        for change in [
            ">STATE:9,RECONNECTING,ping-restart,,,\r\n",
            ">STATE:9,CONNECTED,SUCCESS,10.8.0.3,,\r\n",
            ">FATAL:private detail\r\n",
        ] {
            let (output, mut input) = io::pipe().unwrap();
            let (ready, follower) = follow(BufReader::new(output)).unwrap();
            input
                .write_all(b">INFO:hello\r\n>STATE:2,CONNECTED,SUCCESS,10.8.0.2,,\r\n")
                .unwrap();
            ready.recv().unwrap().unwrap();
            input
                .write_all(
                    b">BYTECOUNT:1,2\r\n>LOG:3,I,TLS: soft reset\r\n>INFO:x\r\nSUCCESS: y\r\n",
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            assert!(!follower.is_finished());
            input.write_all(change.as_bytes()).unwrap();
            // The pipe is still open, so only the change can end the thread.
            follower.join().unwrap();
        }
    }

    #[test]
    fn failures_are_terminal_and_never_echo_server_text() {
        for failure in [
            ">FATAL:",
            "ERROR:",
            ">PASSWORD:Verification Failed: ",
            ">STATE:1,EXITING,",
            ">STATE:1,RECONNECTING,auth-failure,",
        ] {
            let msg = format!("{failure}private detail\n>STATE:2,CONNECTED,SUCCESS,\n");
            let err = wait_ready(&mut msg.as_bytes()).unwrap_err();
            assert!(!format!("{err:?}").contains("private detail"));
        }
    }
}

//! Transactional helper operations. The transport authenticates the owner first.
pub mod awg;
pub mod cancel;
pub mod dispatch;
pub mod failure;
pub mod files;
// Linux device mode. Compiled on Windows too, so its fake-backed tests run on every
// CI host; only the Linux binary wires it to the real system.
#[cfg(any(windows, target_os = "linux"))]
pub mod linux_net;
#[cfg(any(windows, target_os = "linux"))]
pub mod linux_tun;
#[cfg(any(windows, target_os = "linux"))]
pub mod linux_zapret;
pub mod network;
pub mod openvpn;
pub mod zapret;

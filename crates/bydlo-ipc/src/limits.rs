//! Every time limit of the app <-> helper exchange (#756). The helper promises to answer within
//! its limit, and the app always waits longer than that. Otherwise the app would report a
//! timeout for a session that the helper is still starting or has just rolled back.
use std::time::Duration;

/// Longest total wait inside one start: unpacking, the engine and its handshake.
/// OpenVPN needs most of it, because it tries its servers one after another.
pub const START_WAIT: Duration = Duration::from_secs(30);

/// The engine opens its control channel.
pub const CONTROL_CHANNEL: Duration = Duration::from_secs(5);
/// OpenVPN reports an established tunnel after its control channel is open. It gives a silent
/// server 5 seconds before the next one.
pub const OPENVPN_CONNECT: Duration = Duration::from_secs(15);
/// The engine creates its network interface.
pub const LINK_UP: Duration = Duration::from_secs(6);
/// The engine exits on request before it is killed.
pub const GRACEFUL_EXIT: Duration = Duration::from_millis(1500);
/// A killed engine is reaped.
pub const KILLED_EXIT: Duration = Duration::from_secs(2);
/// The system removes the interface of an ended engine.
pub const LINK_DOWN: Duration = Duration::from_secs(2);

/// Helper: a session is stopped and rolled back.
pub const TUN_STOP: Duration = Duration::from_secs(10);
/// Helper: a session is started, or refused after a rollback.
pub const TUN_START: Duration = START_WAIT.saturating_add(TUN_STOP);
/// Helper: a request waits for the operation before it, such as a start being cancelled.
pub const QUEUE: Duration = TUN_STOP;
/// Helper: Status is answered even while an operation runs.
pub const STATUS: Duration = Duration::from_secs(1);
/// Helper: the system proxy of macOS is changed or restored.
pub const PROXY: Duration = Duration::from_secs(3);
/// Helper: Zapret and its firewall table are started.
pub const ZAPRET_START: Duration = Duration::from_secs(30);
/// Helper: Zapret and its firewall table are removed.
pub const ZAPRET_STOP: Duration = Duration::from_secs(20);
/// The service stops: it cancels a start and rolls every session back.
pub const SERVICE_STOP: Duration = app(TUN_STOP.saturating_add(ZAPRET_STOP));
/// Helper: driver packages are unpacked, staged and turned into an adapter.
pub const DRIVER: Duration = Duration::from_secs(255);

/// What the app adds to a helper limit for the exchange itself.
const MARGIN: Duration = Duration::from_secs(5);

/// App: how long to wait for an answer the helper gives within `helper`.
pub const fn app(helper: Duration) -> Duration {
    helper.saturating_add(MARGIN)
}
/// App: a start may first wait for the previous session to be rolled back.
pub const APP_TUN_START: Duration = app(QUEUE.saturating_add(TUN_START));
/// App: Status also rolls the client's own session back when its engine has exited.
pub const APP_STATUS: Duration = app(TUN_STOP);
/// App: a stop is sent only after the answer to the Status request before it.
pub const APP_TUN_STOP: Duration = APP_STATUS.saturating_add(app(TUN_STOP));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_keeps_its_own_limits_and_the_app_waits_longer() {
        // The slowest start on Linux and macOS: OpenVPN, then its interface.
        assert!(CONTROL_CHANNEL + OPENVPN_CONNECT + LINK_UP < START_WAIT);
        // The slowest stop: ask, kill, reap, then wait for the interface.
        assert!(GRACEFUL_EXIT + KILLED_EXIT + LINK_DOWN < TUN_STOP);
        for helper in [
            TUN_START,
            TUN_STOP,
            STATUS,
            PROXY,
            ZAPRET_START,
            ZAPRET_STOP,
            DRIVER,
        ] {
            assert!(app(helper) > helper);
        }
        assert!(APP_TUN_START > QUEUE + TUN_START);
    }
}

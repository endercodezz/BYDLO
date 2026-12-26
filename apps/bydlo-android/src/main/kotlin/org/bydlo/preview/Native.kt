package org.bydlo.preview

/**
 * The connection lives in Rust (apps/bydlo-android/src/vpn.rs). Nothing here starts unless the
 * window or Android requested a connection and the safety policy allowed it. `run`, `watch` and `end`
 * block: never call them on the main thread.
 */
object Native {
    // Reasons for end().
    const val USER = 0
    const val PERMISSION = 1
    const val INTERFACE = 2

    init {
        // Android can start the VPN before the first NativeActivity.
        System.loadLibrary("bydlo_android")
    }

    /** `key value` lines for VpnService.Builder, or null if no connection waits. */
    external fun begin(): String?

    /** Restores only the last successful device profile, on the service worker. */
    external fun restore(service: TunnelService): Boolean
    external fun managed(enabled: Boolean)
    external fun windowVisible(visible: Boolean)

    /** Android closes this window only to open it again with another configuration. */
    external fun windowReplaced()

    /** Starts the engine on the interface. Rust duplicates the descriptor. */
    external fun run(session: Long, tun: Int): Boolean

    /** Returns when the engine no longer runs, for any reason. */
    external fun watch(session: Long)
    external fun session(): Long
    external fun managedRetryMs(previous: Long, connected: Long): Long
    external fun cancelStart()

    /** After watch(): milliseconds before the next attempt, or -1 when the connection has ended. */
    external fun retry(session: Long): Long

    /** True once for a connection that worked and then failed for good. */
    external fun lost(session: Long): Boolean

    external fun end(reason: Int)

    /**
     * The connection in proxy mode: blocks until it has ended, returns at once if none waits.
     * Calls LocalProxyService.show. True if a working proxy was lost.
     */
    external fun localRun(service: LocalProxyService): Boolean

    /** Does not block. `failed`: Android did not start the service. */
    external fun localStop(failed: Boolean)

    /** TgWsProxy: blocks until the proxy has stopped. Returns at once if no start waits. */
    external fun proxyRun()

    /** Does not block. `failed`: Android did not start the service. */
    external fun proxyStop(failed: Boolean)
}

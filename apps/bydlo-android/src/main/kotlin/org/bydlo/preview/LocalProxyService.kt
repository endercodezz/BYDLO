package org.bydlo.preview

import android.app.Notification
import android.app.NotificationManager

/** The connection in proxy mode (#923). It needs no VPN consent and changes no routes. */
class LocalProxyService : LocalService(NOTIFICATION, TunnelService.CHANNEL) {
    @Volatile private var destroyed = false

    override fun serve() {
        if (Native.localRun(this)) TunnelService.showLost(this)
    }

    override fun end(failed: Boolean) = Native.localStop(failed)

    override fun starting(): Notification = state(R.string.vpn_connecting)

    /** Called from Rust (vpn.rs) with a value of ProxyState. */
    @Suppress("unused")
    fun show(state: Int) {
        val text = if (state == CONNECTED) R.string.vpn_connected else R.string.vpn_reconnecting
        if (!destroyed) getSystemService(NotificationManager::class.java).notify(NOTIFICATION, state(text))
    }

    override fun onDestroy() {
        destroyed = true
        super.onDestroy()
    }

    private fun state(text: Int): Notification = notification(
        getString(R.string.vpn_channel),
        getString(R.string.local_proxy),
        getString(text),
        getString(R.string.vpn_disconnect),
    )

    private companion object {
        const val NOTIFICATION = 4
        const val CONNECTED = 1
    }
}

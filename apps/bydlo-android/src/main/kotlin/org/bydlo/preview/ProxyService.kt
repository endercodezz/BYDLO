package org.bydlo.preview

import android.app.Notification

/** TgWsProxy (ADR-0009). TunnelService uses the notifications 1 and 2. */
class ProxyService : LocalService(3, "proxy") {
    override fun serve() = Native.proxyRun()

    override fun end(failed: Boolean) = Native.proxyStop(failed)

    override fun starting(): Notification =
        notification("TgWsProxy", "TgWsProxy", getString(R.string.proxy_running), getString(R.string.proxy_stop))
}

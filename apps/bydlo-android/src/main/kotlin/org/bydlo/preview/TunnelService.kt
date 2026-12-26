package org.bydlo.preview

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Brings the VPN interface for the engine and keeps the process in the foreground (ADR-0012,
 * ADR-0016). The window, the notification and Android only end the engine; the service closes
 * the interface and stops itself when the engine no longer runs.
 */
class TunnelService : VpnService() {
    // Everything below runs on this one thread, in order.
    private val worker = ThreadPoolExecutor(1, 1, 5, TimeUnit.SECONDS, LinkedBlockingQueue())
        .apply { allowCoreThreadTimeOut(true) }
    private var tunnel: ParcelFileDescriptor? = null
    // Android stops the service only if no newer start has arrived.
    private var start = 0
    private var managed = false
    private val timer = Handler(Looper.getMainLooper())
    @Volatile private var revoked = false
    private var retryDelay = 0L
    private var generation = 0
    // A connection from the window waits for its next attempt without an interface.
    private var waiting = false
    // ByeDPI has its own name in the notification.
    @Volatile private var title = NAME

    private fun reportManaged(value: Boolean) {
        managed = value
        Native.managed(value)
    }

    override fun onCreate() {
        super.onCreate()
        current = java.lang.ref.WeakReference(this)
    }

    // A user can change the setting while a manually started VPN is already up.
    private fun refreshMode() {
        worker.execute {
            if (!revoked && tunnel != null && Build.VERSION.SDK_INT >= 29) {
                val enabled = isAlwaysOn
                if (managed != enabled) {
                    reportManaged(enabled)
                    showConnected()
                }
            }
        }
    }

    @Suppress("unused") // Called by the platform key store before NativeActivity exists.
    fun unwrapVaultKey(wrapped: ByteArray): ByteArray = VaultKeystore.unwrap(wrapped)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (BuildConfig.MOCK) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val systemStart = intent?.action == SERVICE_INTERFACE || intent?.action == null
        when (intent?.action) {
            CONNECT, SERVICE_INTERFACE, null -> {
                revoked = false
                try {
                    startForeground(NOTIFICATION, notification(R.string.vpn_connecting))
                } catch (e: RuntimeException) {
                    // The consent was withdrawn in between.
                    worker.execute {
                        if (!systemStart) Native.end(Native.INTERFACE)
                        finish(startId)
                    }
                    return START_NOT_STICKY
                }
                worker.execute {
                    if (revoked) return@execute finish(startId)
                    generation++
                    waiting = false
                    if (systemStart) {
                        if (tunnel != null) {
                            start = startId
                            reportManaged(Build.VERSION.SDK_INT < 29 || isAlwaysOn)
                            showConnected()
                            return@execute
                        }
                        // Never launch the consent UI from the background. Platform starts
                        // have no app action on older Android versions.
                        if (!restoreProfile()) return@execute finish(startId)
                    }
                    reportManaged(systemStart)
                    connect(startId)
                }
                if (systemStart) return START_STICKY
            }
            DISCONNECT -> worker.execute {
                if (Build.VERSION.SDK_INT >= 29 && tunnel != null) reportManaged(isAlwaysOn)
                if (!managed) Native.end(Native.USER)
                finish(startId)
            }
            else -> worker.execute { finish(startId) }
        }
        return START_NOT_STICKY
    }

    // The user or another VPN app took the VPN away.
    override fun onRevoke() {
        revoked = true
        if (!BuildConfig.MOCK) Native.cancelStart()
        timer.removeCallbacksAndMessages(null)
        worker.execute {
            reportManaged(false)
            Native.end(Native.USER)
            if (tunnel == null) stopSelf()
        }
    }

    override fun onDestroy() {
        if (current?.get() === this) current = null
        revoked = true
        timer.removeCallbacksAndMessages(null)
        worker.execute {
            if (managed) reportManaged(false)
            if (tunnel != null || waiting) Native.end(Native.USER)
        }
        super.onDestroy()
    }

    private fun restoreProfile(): Boolean = try {
        !revoked && VpnService.prepare(this) == null && Native.restore(this)
    } catch (e: Exception) {
        false
    }

    // A connection from the window: Rust counts the attempts, as on the desktop.
    private fun reconnectOrFinish(startId: Int, session: Long) {
        val delay = Native.retry(session)
        if (delay < 0) {
            if (Native.lost(session)) {
                showLost(this, if (title == NAME) R.string.vpn_lost else R.string.byedpi_lost)
            }
            return finish(startId)
        }
        start = startId
        waiting = true
        val ticket = generation
        getSystemService(NotificationManager::class.java)
            .notify(NOTIFICATION, notification(R.string.vpn_reconnecting))
        timer.postDelayed({
            worker.execute {
                if (ticket != generation || revoked || tunnel != null) return@execute
                waiting = false
                if (Native.session() != session) return@execute finish(startId)
                // Never ask for the permission again in the background.
                if (VpnService.prepare(this) != null) {
                    Native.end(Native.PERMISSION)
                    finish(startId)
                } else {
                    connect(startId)
                }
            }
        }, delay)
    }

    // Only retry engine failures. A missing profile or a revoked permission
    // needs a user action, never a fallback profile or a consent dialog.
    private fun retryOrFinish(startId: Int, session: Long, connected: Long = 0L) {
        if (revoked || Native.session() != session) return finish(startId)
        if (!managed) return reconnectOrFinish(startId, session)
        retryDelay = Native.managedRetryMs(retryDelay, connected)
        start = startId
        val ticket = generation
        getSystemService(NotificationManager::class.java)
            .notify(NOTIFICATION, notification(R.string.vpn_connecting))
        timer.postDelayed({
            worker.execute {
                if (ticket != generation || revoked || tunnel != null) return@execute
                if (Native.session() != session || !restoreProfile()) {
                    finish(startId)
                } else {
                    connect(startId)
                }
            }
        }, retryDelay)
    }

    private fun connect(startId: Int) {
        // The engine of an older interface has already stopped, otherwise begin() returns null.
        val session = Native.session()
        val settings = Native.begin() ?: return finish(startId)
        close()
        title = settings.lineSequence().firstOrNull { it.startsWith("title ") }
            ?.let { "$NAME · ${it.substringAfter(' ')}" } ?: NAME
        val tun = try {
            establish(settings)
        } catch (e: Exception) {
            null
        }
        if (tun == null) {
            Native.end(Native.INTERFACE)
            return finish(startId)
        }
        tunnel = tun
        // On Android 10/11 isAlwaysOn() only recognizes the owner of an established
        // interface. Check before starting the engine, never before establish().
        val always = if (Build.VERSION.SDK_INT >= 29) isAlwaysOn else managed
        if (revoked || (managed && !always)) {
            Native.end(Native.USER)
            close()
            return finish(startId)
        }
        reportManaged(always)
        if (!Native.run(session, tun.fd)) {
            close()
            return retryOrFinish(startId, session)
        }
        val connectedAt = SystemClock.elapsedRealtime()
        start = startId
        getSystemService(NotificationManager::class.java).cancel(LOST)
        showConnected()
        Thread({
            Native.watch(session)
            val connected = SystemClock.elapsedRealtime() - connectedAt
            worker.execute {
                if (tunnel === tun) {
                    close()
                    retryOrFinish(start, session, connected)
                }
            }
        }, "bydlo-watch").start()
    }

    /** Stops the service unless an interface is up or a newer start waits. */
    private fun finish(startId: Int) {
        start = startId
        if (tunnel == null) {
            generation++
            waiting = false
            if (managed) reportManaged(false)
            stopSelf(startId)
        }
    }

    private fun close() {
        try {
            tunnel?.close()
        } catch (e: java.io.IOException) {
            // Nothing is left to release.
        }
        tunnel = null
    }

    private fun establish(settings: String): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(title)
            .setConfigureIntent(window())
            // The engine's own connections must not return into the tunnel.
            .addDisallowedApplication(packageName)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        for (line in settings.lines()) {
            val part = line.split(' ')
            when (part[0]) {
                "exclude" -> if (part[1] != packageName) exclude(builder, part[1])
                "mtu" -> builder.setMtu(part[1].toInt())
                "address" -> builder.addAddress(part[1], part[2].toInt())
                "dns" -> builder.addDnsServer(part[1])
                "route" -> builder.addRoute(part[1], part[2].toInt())
            }
        }
        return builder.establish()
    }

    // Most Android versions accept a package that is not installed. An app removed later must
    // not stop the VPN on the others either; the window warns about it.
    private fun exclude(builder: Builder, name: String) {
        try {
            builder.addDisallowedApplication(name)
        } catch (e: PackageManager.NameNotFoundException) {
            // Nothing to keep outside the VPN.
        }
    }

    private fun showConnected() {
        getSystemService(NotificationManager::class.java)
            .notify(NOTIFICATION, notification(R.string.vpn_connected))
    }

    private fun window(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
    )

    private fun notification(state: Int): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW),
        )
        val stop = PendingIntent.getService(
            this, 0, Intent(this, TunnelService::class.java).setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE,
        )
        val icon = Icon.createWithResource(this, R.drawable.ic_vpn)
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(icon)
            .setContentTitle(title)
            .setContentText(getString(state))
            .setContentIntent(window())
            .setOngoing(true)
        if (!managed && state != R.string.vpn_connecting) {
            builder.addAction(Notification.Action.Builder(icon, getString(R.string.vpn_disconnect), stop).build())
        }
        return builder.build()
    }

    companion object {
        private var current: java.lang.ref.WeakReference<TunnelService>? = null

        fun refreshIfRunning() {
            current?.get()?.refreshMode()
        }

        /** One message without the server, also for the local proxy of the window. */
        fun showLost(context: Context, text: Int = R.string.vpn_lost) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(
                    LOST_CHANNEL, context.getString(R.string.vpn_lost_channel), NotificationManager.IMPORTANCE_DEFAULT,
                ),
            )
            val window = PendingIntent.getActivity(
                context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
            )
            manager.notify(
                LOST,
                Notification.Builder(context, LOST_CHANNEL)
                    .setSmallIcon(Icon.createWithResource(context, R.drawable.ic_vpn))
                    .setContentTitle("BYDLO")
                    .setContentText(context.getString(text))
                    .setContentIntent(window)
                    .setAutoCancel(true)
                    .build(),
            )
        }

        private const val NAME = "BYDLO"
        const val CONNECT = "org.bydlo.CONNECT"
        private const val DISCONNECT = "org.bydlo.DISCONNECT"
        const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private const val LOST_CHANNEL = "vpn-lost"
        private const val LOST = 2
    }
}

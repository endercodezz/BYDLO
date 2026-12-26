package org.bydlo.preview

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.IBinder
import java.util.concurrent.atomic.AtomicInteger

/**
 * Keeps the process in the foreground while a local proxy runs, also with a closed window. Only
 * the open window starts it, and Android never restarts it on its own.
 */
abstract class LocalService(private val id: Int, private val channel: String) : Service() {
    private val workers = AtomicInteger()
    @Volatile private var latest = 0

    /** Blocks until the proxy has ended and its port is free. Returns at once if none waits. */
    protected abstract fun serve()

    /** Does not block. `failed`: Android did not start the service. */
    protected abstract fun end(failed: Boolean)

    protected abstract fun starting(): Notification

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latest = startId
        if (BuildConfig.MOCK) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == STOP) {
            end(false)
            // Otherwise the worker below ends the service when the port is free.
            if (workers.get() == 0) stopSelf(startId)
            return START_NOT_STICKY
        }
        try {
            startForeground(id, starting())
        } catch (e: RuntimeException) {
            end(true)
            if (workers.get() == 0) stopSelf(startId)
            return START_NOT_STICKY
        }
        workers.incrementAndGet()
        Thread({
            serve()
            // A newer start keeps the service: it has its own worker or a newer number.
            if (workers.decrementAndGet() == 0) stopSelf(latest)
        }, "bydlo-proxy").start()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        // After its own end a new start may already wait for the next service.
        if (workers.get() > 0) end(false)
        super.onDestroy()
    }

    protected fun notification(name: String, title: String, text: String, stop: String): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(channel, name, NotificationManager.IMPORTANCE_LOW),
        )
        val window = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val end = PendingIntent.getService(
            this, 0, Intent(this, javaClass).setAction(STOP), PendingIntent.FLAG_IMMUTABLE,
        )
        val icon = Icon.createWithResource(this, R.drawable.ic_vpn)
        return Notification.Builder(this, channel)
            .setSmallIcon(icon)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(window)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(icon, stop, end).build())
            .build()
    }

    private companion object {
        const val STOP = "org.bydlo.STOP_PROXY"
    }
}

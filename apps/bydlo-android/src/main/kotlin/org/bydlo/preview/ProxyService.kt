package org.bydlo.preview

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.IBinder

/**
 * Keeps the process in the foreground while TgWsProxy runs, also with a closed window
 * (ADR-0009). Only the open window starts it, and Android never restarts it on its own.
 */
class ProxyService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (BuildConfig.MOCK) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == STOP) {
            // The worker below ends the service when the port is free.
            Native.proxyStop(false)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        try {
            startForeground(NOTIFICATION, notification())
        } catch (e: RuntimeException) {
            Native.proxyStop(true)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        Thread({
            Native.proxyRun()
            // A newer start keeps the service.
            stopSelf(startId)
        }, "bydlo-proxy").start()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        Native.proxyStop(false)
        super.onDestroy()
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "TgWsProxy", NotificationManager.IMPORTANCE_LOW),
        )
        val window = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this, 0, Intent(this, ProxyService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE,
        )
        val icon = Icon.createWithResource(this, R.drawable.ic_vpn)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(icon)
            .setContentTitle("TgWsProxy")
            .setContentText(getString(R.string.proxy_running))
            .setContentIntent(window)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(icon, getString(R.string.proxy_stop), stop).build())
            .build()
    }

    private companion object {
        const val STOP = "org.bydlo.STOP_PROXY"
        const val CHANNEL = "proxy"
        // TunnelService uses 1 and 2.
        const val NOTIFICATION = 3
    }
}

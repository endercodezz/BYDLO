package org.bydlo.preview

import android.Manifest
import android.app.NativeActivity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.Os
import java.io.InputStream
import android.content.ContentResolver
import android.widget.Toast
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class MainActivity : NativeActivity() {
    // Results of document requests, read by Rust through takeTransfer (bydlo-platform,
    // documents.rs). First byte: 1 opened (see opened()), 2 saved, 3 save failed,
    // 4 read failed, 5 cancelled.
    private val results = DocumentInbox()
    private val saved = AtomicReference<ByteArray?>()
    @Volatile private var awaitingSave = false

    override fun onCreate(savedInstanceState: Bundle?) {
        // NativeActivity loads Slint through JNI in super.onCreate.
        if (BuildConfig.MOCK) {
            Os.setenv("BYDLO_SAFE_DEV", "1", true)
            Os.setenv("BYDLO_MOCK", "1", true)
        }
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) received(intent)
    }

    override fun onResume() {
        super.onResume()
        Native.windowVisible(true)
        if (!BuildConfig.MOCK) TunnelService.refreshIfRunning()
    }

    override fun onPause() {
        Native.windowVisible(false)
        super.onPause()
    }

    override fun onDestroy() {
        results.close()
        // Android may recreate the window while the save dialog is open: keep the file for it.
        if (isFinishing) saving = null
        // super.onDestroy waits for the Rust code of this window.
        if (isChangingConfigurations) Native.windowReplaced()
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        received(intent)
    }

    // Called from Rust through JNI (bydlo-platform, android/jni_keystore.rs).
    @Suppress("unused")
    fun wrapVaultKey(key: ByteArray): ByteArray = VaultKeystore.wrap(key)

    @Suppress("unused")
    fun unwrapVaultKey(wrapped: ByteArray): ByteArray = VaultKeystore.unwrap(wrapped)

    // Called on the network worker, after the Rust client validates and journals the URL.
    // Returns the HTTP status in two bytes and the body of a successful answer.
    @Suppress("unused")
    fun httpsGet(request: ByteArray): ByteArray {
        val limit = java.nio.ByteBuffer.wrap(request).int
        require(limit in 0 until Int.MAX_VALUE)
        val address = String(request, 4, request.size - 4, Charsets.UTF_8)
        val url = java.net.URL(address)
        require(url.protocol == "https" && url.userInfo == null)
        val connection = url.openConnection() as javax.net.ssl.HttpsURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 60_000
            connection.readTimeout = 60_000
            connection.setRequestProperty("User-Agent", "BYDLO")
            val status = connection.responseCode
            val header = byteArrayOf((status shr 8).toByte(), status.toByte())
            if (status !in 200..299) return header
            return header + connection.inputStream.use { bounded(it, limit) }
        } finally {
            connection.disconnect()
        }
    }

    @Suppress("unused")
    fun openDocument(kind: ByteArray): ByteArray {
        val request = OPEN + kind[0]
        val pick = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(if (request == OPEN + IMAGE) "image/*" else "*/*")
        runOnUiThread { start(pick, request) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun readClipboard(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        runOnUiThread {
            val clip = getSystemService(ClipboardManager::class.java).primaryClip
            val text = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).text else null
            acceptText(text, false)
        }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun writeClipboard(text: ByteArray): ByteArray {
        val clip = ClipData.newPlainText("BYDLO", String(text))
        // ClipDescription.EXTRA_IS_SENSITIVE exists since API 33; older systems ignore the key.
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        runOnUiThread { getSystemService(ClipboardManager::class.java).setPrimaryClip(clip) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun saveTransfer(file: ByteArray): ByteArray = saveDocument(file, MIME, TransferProvider.NAME)

    @Suppress("unused")
    fun saveTheme(file: ByteArray): ByteArray = saveDocument(file, "application/json", "theme.json")

    private fun saveDocument(file: ByteArray, mime: String, title: String): ByteArray {
        // Rust clears its array after the call; keep a copy until the user picks a place.
        saved.set(null)
        saving = file.copyOf()
        awaitingSave = true
        val create = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(mime)
            .putExtra(Intent.EXTRA_TITLE, title)
        runOnUiThread { start(create, SAVE) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun shareTransfer(file: ByteArray): ByteArray {
        val shared = TransferProvider.write(this, file)
        val send = Intent(Intent.ACTION_SEND)
            .setType(MIME)
            .putExtra(Intent.EXTRA_STREAM, shared)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        runOnUiThread { startActivity(Intent.createChooser(send, null)) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun takeTransfer(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        // Never let an incoming document consume the acknowledgement of a save.
        if (awaitingSave) {
            val reply = saved.getAndSet(null) ?: return ByteArray(0)
            awaitingSave = false
            return reply
        }
        return results.take()
    }

    @Suppress("unused")
    fun openVpnSettings(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
        return ByteArray(0)
    }

    /** One package name per line. Returns those that Android does not show to BYDLO. */
    @Suppress("unused")
    fun missingPackages(names: ByteArray): ByteArray =
        String(names).lines().filter { name ->
            try {
                packageManager.getApplicationInfo(name, 0)
                false
            } catch (e: PackageManager.NameNotFoundException) {
                true
            }
        }.joinToString("\n").toByteArray()

    // Called from Rust after its safety check. The proxy also works without the notification.
    @Suppress("unused")
    fun startProxy(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        withNotifications(NOTIFY_PROXY)
        return ByteArray(0)
    }

    // The same for the connection in proxy mode.
    @Suppress("unused")
    fun startLocalProxy(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        withNotifications(NOTIFY_LOCAL)
        return ByteArray(0)
    }

    private fun withNotifications(request: Int) {
        runOnUiThread {
            if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), request)
            } else {
                answered(request)
            }
        }
    }

    // The services also work without the notification.
    private fun answered(request: Int) {
        when (request) {
            NOTIFY -> prepareVpn()
            NOTIFY_PROXY -> startProxyService()
            NOTIFY_LOCAL -> startLocalProxyService()
        }
    }

    private fun startLocalProxyService() {
        try {
            startForegroundService(Intent(this, LocalProxyService::class.java))
        } catch (e: RuntimeException) {
            Native.localStop(true)
        }
    }

    private fun startProxyService() {
        try {
            startForegroundService(Intent(this, ProxyService::class.java))
        } catch (e: RuntimeException) {
            Native.proxyStop(true)
        }
    }

    // Called from Rust after its safety check. Android asks for the VPN consent once.
    @Suppress("unused")
    fun connectVpn(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        withNotifications(NOTIFY)
        return ByteArray(0)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        answered(requestCode)
    }

    private fun prepareVpn() {
        val consent = try {
            VpnService.prepare(this)
        } catch (e: RuntimeException) {
            // Some devices have no VPN support or forbid it by policy.
            return refuseVpn()
        }
        if (consent == null) return startVpn()
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(consent, CONSENT)
        } catch (e: ActivityNotFoundException) {
            refuseVpn()
        }
    }

    private fun startVpn() {
        try {
            startForegroundService(Intent(this, TunnelService::class.java).setAction(TunnelService.CONNECT))
        } catch (e: RuntimeException) {
            Thread { Native.end(Native.INTERFACE) }.start()
        }
    }

    private fun refuseVpn() {
        Thread { Native.end(Native.PERMISSION) }.start()
    }

    private fun start(intent: Intent, request: Int) {
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, request)
        } catch (e: ActivityNotFoundException) {
            if (request == SAVE) {
                saving = null
                saved.set(byteArrayOf(3))
            } else if (!results.offer(byteArrayOf(4))) busy()
        }
    }

    @Deprecated("NativeActivity has no Activity Result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data
        when (requestCode) {
            CONSENT -> if (resultCode == RESULT_OK) startVpn() else refuseVpn()
            OPEN + CONFIG, OPEN + IMAGE, OPEN + TRANSFER, OPEN + THEME ->
                if (resultCode == RESULT_OK && uri != null) {
                    read(uri, requestCode - OPEN, false)
                } else if (!results.offer(byteArrayOf(5))) busy()
            SAVE -> {
                val file = saving
                saving = null
                // A recreated window did not ask for this file, so its Rust code expects no reply.
                val reply = if (awaitingSave) saved else null
                if (resultCode != RESULT_OK || uri == null) {
                    reply?.set(byteArrayOf(5))
                    return
                }
                val context = applicationContext
                Thread {
                    val ok = file != null && write(context.contentResolver, uri, file)
                    // The process was restarted and the content is gone.
                    if (file == null) deleteEmpty(context.contentResolver, uri)
                    if (reply != null) {
                        reply.set(byteArrayOf(if (ok) 2 else 3))
                    } else {
                        val message = if (ok) R.string.document_saved else R.string.document_not_saved
                        Handler(Looper.getMainLooper()).post {
                            Toast.makeText(context, message, Toast.LENGTH_LONG).show()
                        }
                    }
                }.start()
            }
        }
    }

    // A file, image or text opened or shared with BYDLO from another app.
    private fun received(intent: Intent?) {
        // Android repeats the intent when the user returns through the list of recent apps.
        if (intent == null || intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        val uri: Uri? = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            else -> null
        }
        if (uri != null) {
            // Only another app's provider: a file: URI could point into this app's own data.
            if (uri.scheme != "content" || uri.authority == TransferProvider.AUTHORITY) return
            read(uri, if (intent.type?.startsWith("image/") == true) IMAGE else CONFIG, true)
        } else if (intent.action == Intent.ACTION_SEND) {
            val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT) ?: return
            acceptText(text, true)
        }
    }

    private fun busy() {
        Toast.makeText(applicationContext, R.string.document_busy, Toast.LENGTH_SHORT).show()
    }

    private fun acceptText(text: CharSequence?, shared: Boolean) {
        val bytes = if (text == null || text.length > LIMIT) null else text.toString().toByteArray()
        val result = if (bytes == null || bytes.size > LIMIT) byteArrayOf(4) else opened(CONFIG, shared, "", bytes)
        if (!results.offer(result)) busy()
    }

    private fun read(uri: Uri, kind: Int, shared: Boolean) {
        // The worker holds no Activity reference, even if a provider stops responding.
        val resolver = applicationContext.contentResolver
        if (!results.read {
            val bytes = resolver.openInputStream(uri)?.use { bounded(it, if (kind == THEME) 4096 else LIMIT) }
            if (bytes == null) byteArrayOf(4) else opened(kind, shared, name(resolver, uri), bytes)
        }) busy()
    }

    private companion object {
        // The file for the open save dialog. It outlives a recreated window.
        @Volatile private var saving: ByteArray? = null

        const val SAVE = 2
        const val CONSENT = 3
        const val NOTIFY = 4
        const val NOTIFY_PROXY = 5
        const val NOTIFY_LOCAL = 6
        // Plus the kind.
        const val OPEN = 10

        // Kind in documents.rs.
        const val CONFIG = 0
        const val IMAGE = 1
        const val TRANSFER = 2
        const val THEME = 3
        const val MIME = "application/octet-stream"
        // IMPORT_BYTES in bydlo-core.
        const val LIMIT = 8 * 1024 * 1024
    }
}

private fun write(resolver: ContentResolver, uri: Uri, file: ByteArray): Boolean = try {
    resolver.openOutputStream(uri, "wt")?.use { it.write(file) } != null
} catch (e: Exception) {
    false
}

// The user may have picked an existing file: never delete one with content.
private fun deleteEmpty(resolver: ContentResolver, uri: Uri) {
    try {
        val size = resolver.openFileDescriptor(uri, "r")?.use { it.statSize }
        if (size == 0L) DocumentsContract.deleteDocument(resolver, uri)
    } catch (e: Exception) {
        // The provider does not support it. The message still says that nothing was saved.
    }
}

private fun name(contentResolver: ContentResolver, uri: Uri): String = try {
    contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    }
} catch (e: Exception) {
    null
}.orEmpty().take(256).replace("\u0000", "")

private fun opened(kind: Int, shared: Boolean, name: String, content: ByteArray): ByteArray =
    byteArrayOf(1, kind.toByte(), if (shared) 1 else 0) + name.toByteArray() + 0 + content

// At most limit + 1 bytes: Rust rejects anything longer than the limit as too large.
private fun bounded(input: InputStream, limit: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(64 * 1024)
    while (out.size() <= limit) {
        val n = input.read(buffer, 0, minOf(buffer.size, limit + 1 - out.size()))
        if (n < 0) break
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}


// One provider read per process, one pending result per live window. No queued
// work behind blocked providers and no strong reference back to the Activity.
private class DocumentInbox {
    private var closed = false
    private var reading = false
    private var pending: ByteArray? = null

    @Synchronized
    fun offer(bytes: ByteArray): Boolean {
        if (closed || reading || pending != null) return false
        pending = bytes
        return true
    }

    @Synchronized
    fun read(load: () -> ByteArray): Boolean {
        if (closed || reading || pending != null) return false
        reading = true
        try {
            reader.execute {
                val reply = try {
                    load()
                } catch (e: Exception) {
                    byteArrayOf(4)
                }
                synchronized(this) {
                    reading = false
                    if (closed) reply.fill(0) else pending = reply
                }
            }
        } catch (e: RejectedExecutionException) {
            reading = false
            return false
        }
        return true
    }

    @Synchronized
    fun take(): ByteArray {
        val result = pending ?: return ByteArray(0)
        pending = null
        return result
    }

    @Synchronized
    fun close() {
        closed = true
        pending?.fill(0)
        pending = null
    }

    private companion object {
        val reader = ThreadPoolExecutor(0, 1, 5, TimeUnit.SECONDS, SynchronousQueue<Runnable>())
    }
}

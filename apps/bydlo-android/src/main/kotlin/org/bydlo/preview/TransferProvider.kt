package org.bydlo.preview

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException
import java.util.UUID

/** Read-only, time-limited grants. A delayed reader can never open a later export. */
class TransferProvider : ContentProvider() {
    companion object {
        const val NAME = "profiles.bydlo"
        const val AUTHORITY = BuildConfig.APPLICATION_ID + ".transfer"
        private const val LIFETIME_MS = 60L * 60L * 1000L
        private const val MAX_FILES = 8
        private val token = Regex("[a-f0-9-]{36}[.]bydlo")

        private fun directory(context: Context) = File(context.cacheDir, "transfer")
        private fun shareUri(name: String) = Uri.parse("content://" + AUTHORITY + "/" + name)
        private fun fresh(file: File) = System.currentTimeMillis() - file.lastModified() in 0L until LIFETIME_MS

        @Synchronized
        fun write(context: Context, bytes: ByteArray): Uri {
            val dir = directory(context)
            dir.mkdirs()
            val target = File(dir, UUID.randomUUID().toString() + ".bydlo")
            val temporary = File.createTempFile("share", ".tmp", dir)
            try {
                temporary.writeBytes(bytes)
                if (!temporary.renameTo(target)) throw FileNotFoundException(NAME)
            } finally {
                temporary.delete()
            }
            dir.listFiles()?.filter { it != target && it.isFile }
                ?.sortedByDescending { it.lastModified() }
                ?.forEachIndexed { index, file ->
                    if (index >= MAX_FILES - 1 || !fresh(file) || !token.matches(file.name)) file.delete()
                }
            return shareUri(target.name)
        }
    }

    override fun onCreate(): Boolean = true

    private fun shared(uri: Uri): File {
        val context = context ?: throw FileNotFoundException(NAME)
        val name = uri.lastPathSegment ?: throw FileNotFoundException(NAME)
        if (!token.matches(name) || uri != shareUri(name)) throw FileNotFoundException(NAME)
        val file = File(directory(context), name)
        if (!fresh(file)) {
            file.delete()
            throw FileNotFoundException(NAME)
        }
        return file
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw SecurityException("read-only")
        return ParcelFileDescriptor.open(shared(uri), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun getType(uri: Uri): String = "application/octet-stream"

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val file = shared(uri)
        val columns = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        return MatrixCursor(columns, 1).apply { addRow(arrayOf<Any>(NAME, file.length())) }
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException()
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException()
    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = throw UnsupportedOperationException()
}

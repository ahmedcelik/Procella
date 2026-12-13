/*
 * Copyright (c) 2021 2bllw8
 * SPDX-License-Identifier: GPL-3.0-only
 */
package dev.procella.documents.provider

import android.app.AuthenticationRequiredException
import android.app.PendingIntent
import android.content.Intent
import android.database.Cursor
import android.database.MatrixCursor
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Log
import android.webkit.MimeTypeMap
import dev.procella.R
import dev.procella.documents.home.HomeEnvironment
import dev.procella.lock.LockStore
import dev.procella.lock.UnlockActivity
import dev.procella.nativecore.ProcellaCore
import dev.procella.nativecore.VaultStat
import java.io.FileNotFoundException
import java.io.IOException
import java.util.function.Consumer

/**
 * SAF `DocumentsProvider` backed directly by the shared Rust CryFS engine (`ProcellaCore`)
 * using `StorageManager.openProxyFileDescriptor` for zero-plaintext on-the-fly streaming I/O.
 */
class AnemoDocumentProvider : DocumentsProvider() {
    private var lockStore: LockStore? = null
    private lateinit var ioThread: HandlerThread
    private lateinit var ioHandler: Handler

    override fun onCreate(): Boolean {
        val ctx = context ?: return false
        HomeEnvironment.getInstance(ctx)
        lockStore = LockStore.getInstance(ctx)
        lockStore!!.addListener(onLockChanged)

        ioThread = HandlerThread("ProcellaVaultIO").apply { start() }
        ioHandler = Handler(ioThread.looper)
        return true
    }

    override fun shutdown() {
        lockStore?.removeListener(onLockChanged)
        if (::ioThread.isInitialized) {
            ioThread.quitSafely()
        }
        super.shutdown()
    }

    override fun queryRoots(projection: Array<String>?): Cursor {
        if (lockStore!!.isLocked) {
            return EmptyCursor()
        }
        val ctx = context!!
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        var flags = Root.FLAG_LOCAL_ONLY or
            Root.FLAG_SUPPORTS_CREATE or
            Root.FLAG_SUPPORTS_IS_CHILD or
            Root.FLAG_SUPPORTS_EJECT
        if (Build.VERSION.SDK_INT >= 29) {
            flags = flags or Root.FLAG_SUPPORTS_SEARCH
        }
        result.newRow()
            .add(Root.COLUMN_ROOT_ID, HomeEnvironment.ROOT)
            .add(Root.COLUMN_DOCUMENT_ID, HomeEnvironment.ROOT_DOC_ID)
            .add(Root.COLUMN_FLAGS, flags)
            .add(Root.COLUMN_ICON, R.drawable.ic_storage)
            .add(Root.COLUMN_TITLE, ctx.getString(R.string.app_name))
            .add(Root.COLUMN_SUMMARY, ctx.getString(R.string.anemo_description))
        return result
    }

    @Throws(FileNotFoundException::class)
    override fun queryDocument(documentId: String, projection: Array<String>?): Cursor {
        if (lockStore!!.isLocked) {
            return EmptyCursor()
        }
        val vaultPath = docIdToVaultPath(documentId)
        val stat = try {
            ProcellaCore.stat(vaultPath)
        } catch (e: IOException) {
            throw FileNotFoundException("Not found: $documentId (${e.message})")
        }
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        includeRow(result, documentId, displayNameFor(vaultPath), stat)
        return result
    }

    @Throws(FileNotFoundException::class)
    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?,
    ): Cursor {
        if (lockStore!!.isLocked) {
            return EmptyCursor()
        }
        val parentPath = docIdToVaultPath(parentDocumentId)
        val entries = try {
            ProcellaCore.readdir(parentPath)
        } catch (e: IOException) {
            throw FileNotFoundException("Not found: $parentDocumentId (${e.message})")
        }
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        for (entry in entries) {
            val childPath = joinVaultPath(parentPath, entry.name)
            val childDocId = vaultPathToDocId(childPath)
            val stat = try {
                ProcellaCore.stat(childPath)
            } catch (_: IOException) {
                VaultStat(entry.isDir, 0L, 0L)
            }
            includeRow(result, childDocId, entry.name, stat)
        }
        result.setNotificationUri(
            context!!.contentResolver,
            DocumentsContract.buildChildDocumentsUri(HomeEnvironment.AUTHORITY, parentDocumentId),
        )
        return result
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val parent = docIdToVaultPath(parentDocumentId).trimEnd('/')
        val child = docIdToVaultPath(documentId)
        return if (parent.isEmpty()) {
            child.startsWith("/")
        } else {
            child.startsWith("$parent/")
        }
    }

    @Throws(FileNotFoundException::class)
    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        assertUnlocked()
        val vaultPath = docIdToVaultPath(documentId)
        val pfdMode = ParcelFileDescriptor.parseMode(mode)
        if ((pfdMode and ParcelFileDescriptor.MODE_TRUNCATE) != 0) {
            try {
                ProcellaCore.nativeTruncate(vaultPath, 0L)
            } catch (e: IOException) {
                throw FileNotFoundException("Failed to truncate $documentId: ${e.message}")
            }
        }
        val storageManager = context!!.getSystemService(StorageManager::class.java)
        return try {
            storageManager.openProxyFileDescriptor(
                pfdMode,
                ProcellaProxyCallback(vaultPath),
                ioHandler,
            )
        } catch (e: IOException) {
            Log.e(TAG, "openProxyFileDescriptor failed for $documentId", e)
            throw FileNotFoundException("Unable to open $documentId: ${e.message}")
        }
    }

    override fun createDocument(
        parentDocumentId: String,
        mimeType: String,
        displayName: String,
    ): String {
        assertUnlocked()
        val parentPath = docIdToVaultPath(parentDocumentId)
        val cleanName = PathUtils.buildValidFileName(displayName)
        val targetPath = joinVaultPath(parentPath, cleanName)
        if (Document.MIME_TYPE_DIR == mimeType) {
            ProcellaCore.nativeMkdir(targetPath)
        } else {
            ProcellaCore.nativeCreateFile(targetPath)
        }
        notifyParentChanged(parentDocumentId)
        return vaultPathToDocId(targetPath)
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        assertUnlocked()
        val oldPath = docIdToVaultPath(documentId)
        val parentPath = parentVaultPath(oldPath)
        val newPath = joinVaultPath(parentPath, PathUtils.buildValidFileName(displayName))
        ProcellaCore.nativeRename(oldPath, newPath)
        notifyParentChanged(vaultPathToDocId(parentPath))
        return vaultPathToDocId(newPath)
    }

    override fun moveDocument(
        sourceDocumentId: String,
        sourceParentDocumentId: String,
        targetParentDocumentId: String,
    ): String {
        assertUnlocked()
        val srcPath = docIdToVaultPath(sourceDocumentId)
        val name = displayNameFor(srcPath)
        val dstParentPath = docIdToVaultPath(targetParentDocumentId)
        val dstPath = joinVaultPath(dstParentPath, name)
        ProcellaCore.nativeRename(srcPath, dstPath)
        notifyParentChanged(sourceParentDocumentId)
        notifyParentChanged(targetParentDocumentId)
        return vaultPathToDocId(dstPath)
    }

    override fun deleteDocument(documentId: String) {
        assertUnlocked()
        val path = docIdToVaultPath(documentId)
        val parentPath = parentVaultPath(path)
        ProcellaCore.nativeDelete(path)
        notifyParentChanged(vaultPathToDocId(parentPath))
    }

    override fun removeDocument(documentId: String, parentDocumentId: String) {
        deleteDocument(documentId)
    }

    override fun ejectRoot(rootId: String) {
        if (HomeEnvironment.ROOT == rootId) {
            lockStore?.lock()
        }
    }

    private fun includeRow(
        cursor: MatrixCursor,
        docId: String,
        displayName: String,
        stat: VaultStat,
    ) {
        val mime = if (stat.isDir) Document.MIME_TYPE_DIR else mimeTypeForName(displayName)
        var flags = Document.FLAG_SUPPORTS_DELETE or
            Document.FLAG_SUPPORTS_RENAME or
            Document.FLAG_SUPPORTS_MOVE
        flags = if (stat.isDir) {
            flags or Document.FLAG_DIR_SUPPORTS_CREATE
        } else {
            flags or Document.FLAG_SUPPORTS_WRITE
        }
        cursor.newRow()
            .add(Document.COLUMN_DOCUMENT_ID, docId)
            .add(Document.COLUMN_DISPLAY_NAME, displayName)
            .add(Document.COLUMN_SIZE, stat.size)
            .add(Document.COLUMN_MIME_TYPE, mime)
            .add(Document.COLUMN_LAST_MODIFIED, stat.modifiedMs)
            .add(Document.COLUMN_FLAGS, flags)
    }

    private fun notifyParentChanged(parentDocId: String) {
        context?.contentResolver?.notifyChange(
            DocumentsContract.buildChildDocumentsUri(HomeEnvironment.AUTHORITY, parentDocId),
            null,
        )
    }

    private fun assertUnlocked() {
        if (lockStore!!.isLocked) {
            val ctx = context
            val intent = Intent(ctx, UnlockActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            throw AuthenticationRequiredException(
                Throwable("Locked Procella vault"),
                PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE),
            )
        }
    }

    private val onLockChanged = Consumer { _: Boolean ->
        context?.contentResolver?.notifyChange(
            DocumentsContract.buildRootsUri(HomeEnvironment.AUTHORITY),
            null,
        )
    }

    private class ProcellaProxyCallback(private val vaultPath: String) :
        ProxyFileDescriptorCallback() {
        override fun onGetSize(): Long {
            return try {
                ProcellaCore.stat(vaultPath).size
            } catch (e: IOException) {
                throw ErrnoException("onGetSize", OsConstants.EIO, e)
            }
        }

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
            return try {
                val n = ProcellaCore.nativeReadAt(vaultPath, offset, data, size)
                if (n < 0) throw ErrnoException("onRead", OsConstants.EIO)
                n
            } catch (e: IOException) {
                throw ErrnoException("onRead", OsConstants.EIO, e)
            }
        }

        override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
            return try {
                val n = ProcellaCore.nativeWriteAt(vaultPath, offset, data, size)
                if (n < 0) throw ErrnoException("onWrite", OsConstants.EIO)
                n
            } catch (e: IOException) {
                throw ErrnoException("onWrite", OsConstants.EIO, e)
            }
        }

        override fun onFsync() {
            // Every block write in CryFsBlockStore already uses atomic temp + fsync + rename.
        }

        override fun onRelease() {
            // No unmanaged native handles to release.
        }
    }

    companion object {
        private const val TAG = "ProcellaDocProvider"

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE,
        )

        private fun docIdToVaultPath(docId: String): String {
            if (docId == HomeEnvironment.ROOT_DOC_ID) return "/"
            val prefix = "${HomeEnvironment.ROOT_DOC_ID}/"
            return if (docId.startsWith(prefix)) {
                "/" + docId.removePrefix(prefix)
            } else {
                "/"
            }
        }

        private fun vaultPathToDocId(path: String): String {
            val trimmed = path.trim('/')
            return if (trimmed.isEmpty()) {
                HomeEnvironment.ROOT_DOC_ID
            } else {
                "${HomeEnvironment.ROOT_DOC_ID}/$trimmed"
            }
        }

        private fun joinVaultPath(parent: String, name: String): String =
            if (parent == "/" || parent.isEmpty()) "/$name" else "${parent.trimEnd('/')}/$name"

        private fun parentVaultPath(path: String): String {
            val trimmed = path.trimEnd('/')
            val idx = trimmed.lastIndexOf('/')
            return if (idx <= 0) "/" else trimmed.substring(0, idx)
        }

        private fun displayNameFor(path: String): String {
            val trimmed = path.trimEnd('/')
            if (trimmed.isEmpty()) return "Procella"
            val idx = trimmed.lastIndexOf('/')
            return if (idx < 0) trimmed else trimmed.substring(idx + 1)
        }

        private fun mimeTypeForName(name: String): String {
            val ext = name.substringAfterLast('.', "").lowercase()
            return if (ext.isNotEmpty()) {
                MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
            } else {
                "application/octet-stream"
            }
        }
    }
}

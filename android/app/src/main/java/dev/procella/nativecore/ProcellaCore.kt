/*
 * SPDX-License-Identifier: GPL-3.0-only
 */
package dev.procella.nativecore

import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException

data class VaultStat(
    val isDir: Boolean,
    val size: Long,
    val modifiedMs: Long,
)

data class VaultDirEntry(
    val name: String,
    val isDir: Boolean,
)

/**
 * JNI bridge to the shared Rust CryFS core (`crates/android-ffi` -> `libandroid_ffi.so`).
 * Unified with `procella-windows` and `procella-linux` over `fs_bridge::VaultSession`.
 */
object ProcellaCore {
    init {
        System.loadLibrary("android_ffi")
    }

    @JvmStatic external fun nativeVaultExists(baseDir: String): Boolean
    @JvmStatic external fun nativeInitVault(baseDir: String, password: String): Boolean
    @JvmStatic external fun nativeUnlockVault(baseDir: String, password: String): Boolean
    @JvmStatic external fun nativeLockVault()
    @JvmStatic external fun nativeIsLocked(): Boolean
    @JvmStatic external fun nativeSetAutoLockMinutes(minutes: Long)
    @JvmStatic external fun nativeChangePassword(baseDir: String, oldPassword: String, newPassword: String): Boolean

    @JvmStatic external fun nativeStatJson(path: String): String?
    @JvmStatic external fun nativeReadDirJson(path: String): String?
    @JvmStatic external fun nativeMkdir(path: String)
    @JvmStatic external fun nativeCreateFile(path: String)
    @JvmStatic external fun nativeReadAt(path: String, offset: Long, outBuf: ByteArray, size: Int): Int
    @JvmStatic external fun nativeWriteAt(path: String, offset: Long, data: ByteArray, size: Int): Int
    @JvmStatic external fun nativeTruncate(path: String, newSize: Long)
    @JvmStatic external fun nativeRename(from: String, to: String)
    @JvmStatic external fun nativeDelete(path: String)

    fun vaultExists(baseDir: String): Boolean = nativeVaultExists(baseDir)

    fun initVault(baseDir: String, password: String): Boolean = nativeInitVault(baseDir, password)

    fun unlockVault(baseDir: String, password: String): Boolean = nativeUnlockVault(baseDir, password)

    fun lockVault() = nativeLockVault()

    fun isLocked(): Boolean = nativeIsLocked()

    fun setAutoLockMinutes(minutes: Long) = nativeSetAutoLockMinutes(minutes)

    fun changePassword(baseDir: String, oldPassword: String, newPassword: String): Boolean =
        nativeChangePassword(baseDir, oldPassword, newPassword)

    @Throws(IOException::class)
    fun stat(path: String): VaultStat {
        val raw = nativeStatJson(path) ?: throw IOException("stat failed for $path")
        val obj = JSONObject(raw)
        return VaultStat(
            isDir = obj.getBoolean("is_dir"),
            size = obj.getLong("size"),
            modifiedMs = obj.getLong("modified_ms"),
        )
    }

    @Throws(IOException::class)
    fun readdir(path: String): List<VaultDirEntry> {
        val raw = nativeReadDirJson(path) ?: throw IOException("readdir failed for $path")
        val arr = JSONArray(raw)
        val out = ArrayList<VaultDirEntry>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.getJSONObject(i)
            out.add(
                VaultDirEntry(
                    name = obj.getString("name"),
                    isDir = obj.getBoolean("is_dir"),
                ),
            )
        }
        return out
    }
}

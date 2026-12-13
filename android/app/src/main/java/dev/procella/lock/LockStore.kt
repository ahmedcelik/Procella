/*
 * Copyright (c) 2021 2bllw8
 * Copyright (c) 2024 nain
 * SPDX-License-Identifier: GPL-3.0-only
 */
package dev.procella.lock

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.SharedPreferences
import android.hardware.biometrics.BiometricManager
import android.os.Build
import dev.procella.documents.home.HomeEnvironment
import dev.procella.nativecore.ProcellaCore
import java.util.function.Consumer
import kotlin.concurrent.Volatile

/**
 * Unified lock & vault session controller backed by the shared Rust CryFS core (`ProcellaCore`).
 * Drives both `AnemoDocumentProvider` (SAF) and `LockTileService` (Quick Settings tile).
 */
class LockStore private constructor(context: Context) {
    private val appContext: Context = context.applicationContext
    private val preferences: SharedPreferences =
        appContext.getSharedPreferences(LOCK_PREFERENCES, Context.MODE_PRIVATE)
    private val listeners: MutableList<Consumer<Boolean>> = ArrayList()
    private val biometricManager: BiometricManager? =
        if (Build.VERSION.SDK_INT >= 29) {
            appContext.getSystemService(BiometricManager::class.java)
        } else {
            null
        }
    private val jobScheduler: JobScheduler = appContext.getSystemService(JobScheduler::class.java)
    private val autoLockComponent: ComponentName =
        ComponentName(appContext, AutoLockJobService::class.java)

    init {
        if (isAutoLockEnabled) {
            ProcellaCore.setAutoLockMinutes(autoLockDelayMinutes)
        } else {
            ProcellaCore.setAutoLockMinutes(0)
        }
    }

    private fun vaultDir(): String =
        HomeEnvironment.getInstance(appContext)!!.baseDir.toAbsolutePath().toString()

    @get:Synchronized
    val isLocked: Boolean
        get() = ProcellaCore.isLocked()

    @Synchronized
    fun lock() {
        ProcellaCore.lockVault()
        cancelAutoLock()
        notifyLockChanged(true)
    }

    @Synchronized
    fun unlock() {
        if (!ProcellaCore.isLocked()) {
            if (isAutoLockEnabled) {
                scheduleAutoLock()
            }
            notifyLockChanged(false)
        }
    }

    @Synchronized
    fun unlockWithPassword(password: String): Boolean {
        val ok = ProcellaCore.unlockVault(vaultDir(), password)
        if (ok) {
            if (isAutoLockEnabled) {
                ProcellaCore.setAutoLockMinutes(autoLockDelayMinutes)
                scheduleAutoLock()
            } else {
                ProcellaCore.setAutoLockMinutes(0)
            }
            notifyLockChanged(false)
        }
        return ok
    }

    @Synchronized
    fun setPassword(password: String): Boolean {
        val ok = ProcellaCore.initVault(vaultDir(), password)
        if (ok) {
            if (isAutoLockEnabled) {
                ProcellaCore.setAutoLockMinutes(autoLockDelayMinutes)
                scheduleAutoLock()
            }
            notifyLockChanged(false)
        }
        return ok
    }

    @Synchronized
    fun changePassword(oldPassword: String, newPassword: String): Boolean =
        ProcellaCore.changePassword(vaultDir(), oldPassword, newPassword)

    @Synchronized
    fun passwordMatch(password: String): Boolean = unlockWithPassword(password)

    @Synchronized
    fun hasPassword(): Boolean = ProcellaCore.vaultExists(vaultDir())

    @Synchronized
    fun removePassword() {
        // CryFS vaults are always encrypted with a password; no-op for safety.
    }

    @get:Synchronized
    @set:Synchronized
    var isAutoLockEnabled: Boolean
        get() = preferences.getBoolean(KEY_AUTO_LOCK, DEFAULT_AUTO_LOCK_VALUE)
        set(enabled) {
            preferences.edit().putBoolean(KEY_AUTO_LOCK, enabled).apply()
            ProcellaCore.setAutoLockMinutes(if (enabled) autoLockDelayMinutes else 0)

            if (!isLocked) {
                if (enabled) {
                    scheduleAutoLock()
                } else {
                    cancelAutoLock()
                }
            }
        }

    @get:Synchronized
    @set:Synchronized
    var autoLockDelayMinutes: Long
        get() = preferences.getLong(KEY_AUTO_LOCK_DELAY_MINUTES, DEFAULT_AUTO_LOCK_DELAY_MINUTES)
        set(delayMinutes) {
            preferences.edit().putLong(KEY_AUTO_LOCK_DELAY_MINUTES, delayMinutes).apply()
            if (isAutoLockEnabled) {
                ProcellaCore.setAutoLockMinutes(delayMinutes)
            }

            if (!isLocked && isAutoLockEnabled) {
                cancelAutoLock()
                scheduleAutoLock()
            }
        }

    fun canAuthenticateBiometric(): Boolean =
        Build.VERSION.SDK_INT >= 29 &&
            biometricManager != null &&
            biometricManager.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Biometrics act strictly as a 2FA gate before password entry — never standalone unlock.
     */
    @get:Synchronized
    @set:Synchronized
    var isBiometricUnlockEnabled: Boolean
        get() = canAuthenticateBiometric() && preferences.getBoolean(KEY_BIOMETRIC_UNLOCK, false)
        set(enabled) {
            preferences.edit().putBoolean(KEY_BIOMETRIC_UNLOCK, enabled).apply()
        }

    fun addListener(listener: Consumer<Boolean>) {
        synchronized(listeners) {
            listeners.add(listener)
        }
    }

    fun removeListener(listener: Consumer<Boolean>) {
        synchronized(listeners) {
            listeners.remove(listener)
        }
    }

    private fun notifyLockChanged(locked: Boolean) {
        val snapshot = synchronized(listeners) { ArrayList(listeners) }
        snapshot.forEach { it.accept(locked) }
    }

    private fun scheduleAutoLock() {
        jobScheduler.schedule(
            JobInfo.Builder(AUTO_LOCK_JOB_ID, autoLockComponent)
                .setMinimumLatency(autoLockDelayMinutes * 60L * 1000L)
                .build(),
        )
    }

    private fun cancelAutoLock() {
        jobScheduler.cancel(AUTO_LOCK_JOB_ID)
    }

    companion object {
        private const val LOCK_PREFERENCES = "lock_store"
        private const val KEY_AUTO_LOCK = "auto_lock"
        private const val KEY_AUTO_LOCK_DELAY_MINUTES = "auto_lock_delay_minutes"
        private const val KEY_BIOMETRIC_UNLOCK = "biometric_unlock"
        private const val DEFAULT_AUTO_LOCK_VALUE = true
        private const val DEFAULT_AUTO_LOCK_DELAY_MINUTES = 15L
        private const val AUTO_LOCK_JOB_ID = 64

        @Volatile
        private var instance: LockStore? = null

        @JvmStatic
        fun getInstance(context: Context): LockStore? {
            if (instance == null) {
                synchronized(LockStore::class.java) {
                    if (instance == null) {
                        instance = LockStore(context.applicationContext)
                    }
                }
            }
            return instance
        }
    }
}

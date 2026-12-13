/*
 * Copyright (c) 2022 2bllw8
 * SPDX-License-Identifier: GPL-3.0-only
 */
package dev.procella.lock

import android.app.Activity
import android.content.DialogInterface
import android.content.Intent
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import androidx.annotation.RequiresApi
import dev.procella.R
import dev.procella.config.ConfigurationActivity
import dev.procella.config.password.PasswordTextListener
import dev.procella.lock.LockStore.Companion.getInstance
import dev.procella.shell.LauncherActivity

/**
 * Unlocks the CryFS vault via password (with optional biometric 2FA gate — biometrics never unlock alone).
 */
class UnlockActivity : Activity() {
    private var lockStore: LockStore? = null
    private var onUnlocked: Runnable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        lockStore = getInstance(this)
        onUnlocked = getOnUnlocked(intent)

        if (!lockStore!!.hasPassword()) {
            // No CryFS vault initialized yet — send user to configuration to set initial vault password
            startActivity(Intent(this, ConfigurationActivity::class.java))
            setResult(RESULT_CANCELED)
            finish()
            return
        }

        if (lockStore!!.isBiometricUnlockEnabled) {
            // Biometrics act strictly as 2FA gate before password entry
            verifyBiometric2faThenShowPassword()
        } else {
            setupUI()
        }
    }

    private fun setupUI() {
        setContentView(R.layout.password_input)
        setFinishOnTouchOutside(true)

        val passwordField = findViewById<EditText>(R.id.passwordFieldView)
        val configBtn = findViewById<ImageView>(R.id.configurationButton)
        val unlockBtn = findViewById<Button>(R.id.unlockButton)
        val cancelBtn = findViewById<Button>(R.id.cancelButton)

        passwordField.addTextChangedListener(
            PasswordTextListener { _: String? ->
                unlockBtn.isEnabled = passwordField.text.length >= MIN_PASSWORD_LENGTH
            },
        )

        configBtn.setOnClickListener { _: View? ->
            startActivity(Intent(this, ConfigurationActivity::class.java))
            setResult(RESULT_CANCELED)
            finish()
        }

        unlockBtn.isEnabled = false
        unlockBtn.setOnClickListener { _: View? ->
            val value = passwordField.text.toString()
            if (lockStore!!.unlockWithPassword(value)) {
                onUnlocked!!.run()
            } else {
                passwordField.error = getString(R.string.password_error_wrong)
            }
        }

        cancelBtn.setOnClickListener { _: View? ->
            setResult(RESULT_CANCELED)
            finish()
        }
    }

    @RequiresApi(29)
    private fun verifyBiometric2faThenShowPassword() {
        val executor = mainExecutor
        val cancellationSignal = CancellationSignal()
        cancellationSignal.setOnCancelListener { this.finish() }

        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.tile_unlock))
            .setDescription(getString(R.string.password_input_biometric_message))
            .setNegativeButton(
                getString(android.R.string.cancel),
                executor,
            ) { _: DialogInterface?, _: Int -> finish() }
            .build()
        prompt.authenticate(
            cancellationSignal,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    // 2FA passed -> now require password to derive CryFS keys
                    setupUI()
                }

                override fun onAuthenticationFailed() {
                    setResult(RESULT_CANCELED)
                    finish()
                }
            },
        )
    }

    private fun getOnUnlocked(intent: Intent): Runnable {
        return if (intent.getBooleanExtra(OPEN_AFTER_UNLOCK, false)) {
            Runnable {
                startActivity(Intent(this, LauncherActivity::class.java))
                setResult(RESULT_OK)
                finish()
            }
        } else {
            Runnable {
                setResult(RESULT_OK)
                finish()
            }
        }
    }

    companion object {
        const val OPEN_AFTER_UNLOCK: String = "open_after_unlock"
        private const val MIN_PASSWORD_LENGTH = 1
    }
}

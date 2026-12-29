package com.mktr.termismus.biometric

import android.app.Activity
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class EnableArgs {
    lateinit var secret: String
}

/**
 * Keeps the master password encrypted with a hardware-backed key that Android
 * only releases for one operation after a strong (class 3) biometric match.
 * Enrolling a new fingerprint or face destroys the key.
 */
@TauriPlugin
class BiometricVaultPlugin(private val activity: Activity) : Plugin(activity) {
    private val prefs = activity.getSharedPreferences("biometric_vault", Context.MODE_PRIVATE)

    @Command
    fun status(invoke: Invoke) {
        val support = when (BiometricManager.from(activity).canAuthenticate(BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> "ready"
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "none_enrolled"
            else -> "unsupported"
        }
        invoke.resolve(JSObject().apply {
            put("support", support)
            put("enabled", prefs.contains(CIPHERTEXT))
        })
    }

    @Command
    fun enable(invoke: Invoke) {
        val secret = invoke.parseArgs(EnableArgs::class.java).secret
        guarded(invoke) {
            clear()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, createKey())
            prompt(invoke, cipher, "Aktifkan buka dengan biometrik") { c ->
                val ct = c.doFinal(secret.toByteArray(Charsets.UTF_8))
                val saved = prefs.edit()
                    .putString(IV, Base64.encodeToString(c.iv, Base64.NO_WRAP))
                    .putString(CIPHERTEXT, Base64.encodeToString(ct, Base64.NO_WRAP))
                    .commit()
                if (saved) invoke.resolve() else invoke.reject("Gagal menyimpan", "FAILED")
            }
        }
    }

    @Command
    fun unlock(invoke: Invoke) {
        val iv = prefs.getString(IV, null)
        val ct = prefs.getString(CIPHERTEXT, null)
        if (iv == null || ct == null) {
            invoke.reject("Buka dengan biometrik belum aktif", "NOT_ENABLED")
            return
        }
        guarded(invoke) {
            val key = keyStore().getKey(ALIAS, null) as? SecretKey
            if (key == null) {
                clear()
                invoke.reject(INVALIDATED_MSG, "INVALIDATED")
                return@guarded
            }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            prompt(invoke, cipher, "Buka vault TERMISMUS") { c ->
                val secret = String(c.doFinal(Base64.decode(ct, Base64.NO_WRAP)), Charsets.UTF_8)
                invoke.resolve(JSObject().apply { put("secret", secret) })
            }
        }
    }

    @Command
    fun disable(invoke: Invoke) = guarded(invoke) {
        clear()
        invoke.resolve()
    }

    private fun prompt(invoke: Invoke, cipher: Cipher, title: String, onSuccess: (Cipher) -> Unit) {
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setNegativeButtonText("Pakai master password")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                guarded(invoke) { onSuccess(result.cryptoObject!!.cipher!!) }
            }

            override fun onAuthenticationError(code: Int, message: CharSequence) {
                val cancelled = code == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                    code == BiometricPrompt.ERROR_USER_CANCELED ||
                    code == BiometricPrompt.ERROR_CANCELED
                invoke.reject(message.toString(), if (cancelled) "CANCELLED" else "FAILED")
            }
        }
        activity.runOnUiThread {
            guarded(invoke) {
                val host = activity as FragmentActivity
                // In the background (e.g. screen locked) authenticate() is dropped without a callback.
                if (host.supportFragmentManager.isStateSaved) {
                    invoke.reject("Aplikasi tidak di layar depan", "CANCELLED")
                    return@guarded
                }
                BiometricPrompt(host, ContextCompat.getMainExecutor(activity), callback)
                    .authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }
        }
    }

    /** Never lets an exception escape: the message is generic so no secret can leak. */
    private fun guarded(invoke: Invoke, block: () -> Unit) {
        try {
            block()
        } catch (e: KeyPermanentlyInvalidatedException) {
            clear()
            invoke.reject(INVALIDATED_MSG, "INVALIDATED")
        } catch (e: Exception) {
            invoke.reject("Biometrik gagal: ${e.javaClass.simpleName}", "FAILED")
        }
    }

    private fun createKey(): SecretKey {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec.build())
            generateKey()
        }
    }

    private fun clear() {
        prefs.edit().clear().commit()
        keyStore().deleteEntry(ALIAS)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "termismus_master"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV = "iv"
        const val CIPHERTEXT = "ct"
        const val INVALIDATED_MSG = "Data biometrik HP berubah. Masukkan master password, lalu aktifkan lagi."
    }
}

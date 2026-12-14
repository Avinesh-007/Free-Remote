package com.freeremote.android.deskpilot.security

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class LlmConfig(
    val providerType: String = "OPENAI_COMPATIBLE", // OPENAI_COMPATIBLE or GEMINI
    val baseUrl: String = "https://api.openai.com/v1/chat/completions",
    val modelName: String = "gpt-4o-mini",
    val apiKey: String = ""
) {
    val hasApiKey: Boolean get() = apiKey.isNotBlank()
}

/**
 * Protects external LLM API credentials in app-private storage using an AES-256-GCM key
 * generated inside AndroidKeyStore. Never logs raw secrets or embeds hardcoded credentials.
 */
class AndroidKeystoreSecretStore(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun saveLlmConfig(config: LlmConfig) {
        val editor = prefs.edit()
        editor.putString(KEY_PROVIDER, config.providerType.trim())
        editor.putString(KEY_BASE_URL, config.baseUrl.trim())
        editor.putString(KEY_MODEL, config.modelName.trim())
        if (config.apiKey.isBlank()) {
            editor.remove(KEY_ENCRYPTED_API_KEY)
        } else {
            val encrypted = encryptString(config.apiKey.trim())
            editor.putString(KEY_ENCRYPTED_API_KEY, encrypted)
        }
        editor.apply()
    }

    fun loadLlmConfig(): LlmConfig {
        val provider = prefs.getString(KEY_PROVIDER, "OPENAI_COMPATIBLE") ?: "OPENAI_COMPATIBLE"
        val baseUrl = prefs.getString(KEY_BASE_URL, "https://api.openai.com/v1/chat/completions")
            ?: "https://api.openai.com/v1/chat/completions"
        val model = prefs.getString(KEY_MODEL, "gpt-4o-mini") ?: "gpt-4o-mini"
        val encKey = prefs.getString(KEY_ENCRYPTED_API_KEY, null)
        val rawKey = if (!encKey.isNullOrBlank()) {
            try {
                decryptString(encKey)
            } catch (_: Exception) {
                ""
            }
        } else {
            ""
        }
        return LlmConfig(provider, baseUrl, model, rawKey)
    }

    fun clearApiKey() {
        prefs.edit().remove(KEY_ENCRYPTED_API_KEY).apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun encryptString(plaintext: String): String {
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        iv.copyInto(combined, 1)
        ciphertext.copyInto(combined, 1 + iv.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decryptString(encoded: String): String {
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        if (combined.size < 2) return ""
        val ivLen = combined[0].toInt() and 0xFF
        if (combined.size <= 1 + ivLen) return ""
        val iv = combined.copyOfRange(1, 1 + ivLen)
        val ciphertext = combined.copyOfRange(1 + ivLen, combined.size)
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        val plain = cipher.doFinal(ciphertext)
        return String(plain, Charsets.UTF_8)
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "deskpilot_llm_secret_key_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "deskpilot_secure_prefs"
        private const val KEY_PROVIDER = "llm_provider"
        private const val KEY_BASE_URL = "llm_base_url"
        private const val KEY_MODEL = "llm_model"
        private const val KEY_ENCRYPTED_API_KEY = "llm_api_key_enc"

        fun redactSecret(key: String): String {
            if (key.isBlank()) return "(not set)"
            return if (key.length <= 6) "***" else "${key.take(3)}...${key.takeLast(3)}"
        }
    }
}

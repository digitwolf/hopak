package org.hopak.app.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed secret envelope sealer (`designs/android-tablet-client.md` §4.3 and
 * `designs/secure-key-storage-and-wrapping.md` §3.4).
 *
 * Seals sensitive spoke profiles, post-quantum `QuicIdentitySeed` bytes, and `hpkadm1` mTLS admin
 * bundles under a non-exportable 256-bit `AES/GCM/NoPadding` key inside `AndroidKeyStore`.
 * Prefers discrete G1 StrongBox silicon when present and falls back automatically to the SoC's G2
 * TrustZone TEE (e.g., Samsung Knox `mdfpp` Keymaster 4.0 on Galaxy Tab Active4 Pro).
 */
object KeystoreSeal {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val MASTER_KEY_ALIAS = "org.hopak.keystore.master.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val ENVELOPE_VERSION: Byte = 1
    private const val SEALED_DIR = "sealed_v1"

    enum class BackingTier(val label: String, val isHardwareBacked: Boolean) {
        STRONGBOX("StrongBox Secure Element (G1)", true),
        HARDWARE_TEE("Hardware TrustZone TEE (G2)", true),
        SOFTWARE("Android Keystore Software Fallback", false),
        UNAVAILABLE("Unavailable", false),
    }

    private fun aadFor(slot: String): ByteArray =
        ("hopak/v1/android-keystore\u0000$slot").encodeToByteArray()

    private fun slotFile(context: Context, slot: String): File {
        val dir = File(context.noBackupFilesDir, SEALED_DIR)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return File(dir, "$slot.bin")
    }

    @Synchronized
    private fun getOrCreateMasterKey(context: Context): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(MASTER_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val wantsStrongBox = context.packageManager.hasSystemFeature(
            PackageManager.FEATURE_STRONGBOX_KEYSTORE,
        )
        if (wantsStrongBox) {
            try {
                return generateMasterKey(useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fall through to G2 Hardware TEE.
            } catch (_: Exception) {
                // Fall through to G2 Hardware TEE.
            }
        }
        return generateMasterKey(useStrongBox = false)
    }

    private fun generateMasterKey(useStrongBox: Boolean): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        val builder = KeyGenParameterSpec.Builder(
            MASTER_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    /**
     * Queries the actual hardware backing level of the master wrapping key on this device.
     */
    fun inspectBackingTier(context: Context): BackingTier = try {
        val secretKey = getOrCreateMasterKey(context)
        val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
        val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (keyInfo.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> BackingTier.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> BackingTier.HARDWARE_TEE
                else -> BackingTier.SOFTWARE
            }
        } else {
            @Suppress("DEPRECATION")
            if (keyInfo.isInsideSecureHardware) BackingTier.HARDWARE_TEE else BackingTier.SOFTWARE
        }
    } catch (_: Exception) {
        BackingTier.UNAVAILABLE
    }

    /**
     * Encrypts [plaintext] under the non-exportable `AndroidKeyStore` key and writes it atomically
     * to `noBackupFilesDir/sealed_v1/<slot>.bin`. Does not zero [plaintext] (caller owns it).
     */
    @Synchronized
    fun sealSlot(context: Context, slot: String, plaintext: ByteArray): Result<Unit> = runCatching {
        val key = getOrCreateMasterKey(context)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aadFor(slot))
        val iv = cipher.iv
        require(iv != null && iv.size in 12..16) { "Unexpected Keystore GCM IV length" }
        val ciphertext = cipher.doFinal(plaintext)

        val envelope = ByteArray(2 + iv.size + ciphertext.size)
        envelope[0] = ENVELOPE_VERSION
        envelope[1] = iv.size.toByte()
        System.arraycopy(iv, 0, envelope, 2, iv.size)
        System.arraycopy(ciphertext, 0, envelope, 2 + iv.size, ciphertext.size)

        val target = slotFile(context, slot)
        val tmp = File(target.parentFile, "$slot.tmp")
        tmp.writeBytes(envelope)
        if (!tmp.renameTo(target)) {
            target.writeBytes(envelope)
            tmp.delete()
        }
    }

    /**
     * Unwraps `noBackupFilesDir/sealed_v1/<slot>.bin` and returns a freshly allocated plaintext
     * `ByteArray` that the caller MUST zeroize via [wipe] after use, or `null` if absent.
     */
    @Synchronized
    fun openSlot(context: Context, slot: String): Result<ByteArray?> = runCatching {
        val file = slotFile(context, slot)
        if (!file.exists()) {
            return@runCatching null
        }
        val envelope = file.readBytes()
        require(envelope.size > 2 + 12 + 16) { "Corrupted sealed envelope for $slot" }
        require(envelope[0] == ENVELOPE_VERSION) { "Unsupported sealed envelope version ${envelope[0]}" }
        val ivLen = envelope[1].toInt() and 0xFF
        require(ivLen in 12..16 && envelope.size > 2 + ivLen + 16) { "Invalid GCM IV length in $slot" }

        val key = getOrCreateMasterKey(context)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_BITS, envelope, 2, ivLen)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)
        cipher.updateAAD(aadFor(slot))
        cipher.doFinal(envelope, 2 + ivLen, envelope.size - (2 + ivLen))
    }

    @Synchronized
    fun hasSlot(context: Context, slot: String): Boolean = slotFile(context, slot).exists()

    @Synchronized
    fun deleteSlot(context: Context, slot: String): Boolean {
        val file = slotFile(context, slot)
        if (!file.exists()) return true
        // Overwrite ciphertext before unlink as defense-in-depth alongside non-exportable key custody.
        runCatching {
            val zeros = ByteArray(file.length().coerceAtMost(65536L).toInt())
            file.writeBytes(zeros)
        }
        return file.delete()
    }

    fun wipe(bytes: ByteArray?) {
        if (bytes != null) {
            Arrays.fill(bytes, 0.toByte())
        }
    }
}

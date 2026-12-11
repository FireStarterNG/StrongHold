package org.stronghold.vault

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

enum class SiliconSecurityTier(val badgeText: String, val isDiscreteStrongBox: Boolean) {
    STRONGBOX("StrongBox Hardware Silicon", true),
    HARDWARE_TEE("Hardware TEE Silicon", false),
    KEYSTORE_FALLBACK("OS Keystore", false)
}

data class ProvisionedEnclaveSecrets(
    val k0B64: String,
    val k1B64: String,
    val kbioB64: String?,
    val tier: SiliconSecurityTier
)

/**
 * Manages non-exportable `AndroidKeyStore` `AES-256-GCM` keys (`k0`, `k1`, `kbio`) wrapping
 * 32-byte hardware secrets inside `context.noBackupFilesDir/enclave/`.
 *
 * Counter-forensic properties:
 * - Versioned v2 envelope (`WRAP_VERSION_V2 = 0x02`) binding both the hardware alias and a
 *   per-vault 32-byte instance identifier (`enclave/instance.id`) into `AES-256-GCM` AAD, with
 *   backward-compatible `v1` fallback when reading pre-migration wraps.
 * - Silicon-first duress key destruction: `rotateAliasToChaff` verifies `!ks.containsAlias(alias)`
 *   after `KeyStore.deleteEntry` BEFORE shredding the `.wrap` file and minting replacement chaff,
 *   returning `Boolean` so `StrongHoldViewModel` dispatches `confirm_duress_shred` strictly after
 *   confirmed silicon key deletion.
 */
class HardwareEnclaveCustody(private val context: Context) {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_NOPADDING = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val SECRET_BYTES = 32
        private const val INSTANCE_ID_BYTES = 32
        private const val WRAP_VERSION_V2: Byte = 0x02

        const val ALIAS_K0 = "org.stronghold.vault.k0"
        const val ALIAS_K1 = "org.stronghold.vault.k1"
        const val ALIAS_KBIO = "org.stronghold.vault.kbio"

        private const val FILE_K0 = "k0.wrap"
        private const val FILE_K1 = "k1.wrap"
        private const val FILE_KBIO = "kbio.wrap"
        private const val FILE_INSTANCE_ID = "instance.id"
    }

    private val rng = SecureRandom()
    private val enclaveDir: File = File(context.noBackupFilesDir, "enclave").apply { mkdirs() }

    fun detectSiliconTier(): SiliconSecurityTier {
        val ks = loadKeyStore()
        val probeAlias = listOf(ALIAS_K0, ALIAS_K1).firstOrNull { ks.containsAlias(it) }
        if (probeAlias != null) {
            queryKeySecurityLevel(ks, probeAlias)?.let { return it }
        }
        return if (hasStrongBoxFeature()) {
            SiliconSecurityTier.STRONGBOX
        } else {
            SiliconSecurityTier.HARDWARE_TEE
        }
    }

    fun isBiometricTrapConfigured(): Boolean {
        val ks = loadKeyStore()
        return ks.containsAlias(ALIAS_KBIO) && File(enclaveDir, FILE_KBIO).isFile
    }

    /**
     * Mints a fresh 32-byte per-vault instance tag plus hardware-backed `AES-256-GCM` aliases
     * (`k0`, `k1`, and optionally `kbio`) wrapping 32-byte non-zero CSPRNG secrets to
     * `noBackupFilesDir/enclave/` with versioned instance+alias GCM AAD.
     */
    fun provisionSecrets(armBiometricTrap: Boolean): ProvisionedEnclaveSecrets {
        val instanceId = mintFreshInstanceId()
        val k0Raw = mintAndWrapFreshSecret(ALIAS_K0, FILE_K0, instanceId)
        val k1Raw = mintAndWrapFreshSecret(ALIAS_K1, FILE_K1, instanceId)
        val kbioRaw = if (armBiometricTrap) {
            mintAndWrapFreshSecret(ALIAS_KBIO, FILE_KBIO, instanceId)
        } else {
            deleteAliasAndShredWrap(ALIAS_KBIO, FILE_KBIO)
            null
        }

        val k0B64 = Base64.encodeToString(k0Raw, Base64.NO_WRAP)
        val k1B64 = Base64.encodeToString(k1Raw, Base64.NO_WRAP)
        val kbioB64 = kbioRaw?.let { Base64.encodeToString(it, Base64.NO_WRAP) }

        k0Raw.fill(0)
        k1Raw.fill(0)
        kbioRaw?.fill(0)

        return ProvisionedEnclaveSecrets(
            k0B64 = k0B64,
            k1B64 = k1B64,
            kbioB64 = kbioB64,
            tier = detectSiliconTier()
        )
    }

    /**
     * Unwraps `(k0, k1)` hardware secrets in volatile memory for passphrase composite KDF evaluation.
     */
    fun unwrapSlotSecretsBase64(): Pair<String?, String?> {
        val k0 = unwrapSecretBytes(ALIAS_K0, FILE_K0)
        val k1 = unwrapSecretBytes(ALIAS_K1, FILE_K1)
        val k0B64 = k0?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
        val k1B64 = k1?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
        k0?.fill(0)
        k1?.fill(0)
        return Pair(k0B64, k1B64)
    }

    /**
     * Unwraps the `kbio` honey-trap secret immediately after `BiometricPrompt` succeeds.
     */
    fun unwrapBiometricTrapSecretBase64(): String? {
        val raw = unwrapSecretBytes(ALIAS_KBIO, FILE_KBIO) ?: return null
        val b64 = Base64.encodeToString(raw, Base64.NO_WRAP)
        raw.fill(0)
        return b64
    }

    /**
     * Executes and verifies irreversible Silicon Duress Destruction on `aliasIndex` (`0 -> k0`, `1 -> k1`):
     * 1. Deletes the hardware key from StrongBox / TEE silicon (`KeyStore.deleteEntry`) and
     *    explicitly verifies `!ks.containsAlias(alias)` before proceeding.
     * 2. Overwrites the previous wrapped blob on flash with CSPRNG chaff + `fsync`.
     * 3. Mints a fresh silicon key under the same alias wrapping fresh random chaff so hardware
     *    slot inspection remains uniform while pre-duress flash snapshots become undecryptable.
     *
     * @return `true` iff silicon key deletion was confirmed and replacement chaff was minted.
     */
    fun rotateAliasToChaff(aliasIndex: Int): Boolean {
        val (alias, fileName) = when (aliasIndex) {
            0 -> ALIAS_K0 to FILE_K0
            1 -> ALIAS_K1 to FILE_K1
            else -> return false
        }
        if (!deleteAliasAndShredWrap(alias, fileName)) {
            return false
        }
        return try {
            val instanceId = loadOrCreateInstanceId()
            val chaffSecret = mintAndWrapFreshSecret(alias, fileName, instanceId)
            chaffSecret.fill(0)
            loadKeyStore().containsAlias(alias)
        } catch (_: Exception) {
            false
        }
    }

    private fun mintFreshInstanceId(): ByteArray {
        val id = ByteArray(INSTANCE_ID_BYTES)
        rng.nextBytes(id)
        if (id.all { it == 0.toByte() }) {
            id[0] = 0x3B.toByte()
        }
        writeSyncedFile(File(enclaveDir, FILE_INSTANCE_ID), id)
        return id
    }

    private fun loadExistingInstanceId(): ByteArray? {
        val file = File(enclaveDir, FILE_INSTANCE_ID)
        if (!file.isFile) return null
        val bytes = runCatching { file.readBytes() }.getOrNull() ?: return null
        return if (bytes.size == INSTANCE_ID_BYTES) bytes else null
    }

    private fun loadOrCreateInstanceId(): ByteArray =
        loadExistingInstanceId() ?: mintFreshInstanceId()

    private fun mintAndWrapFreshSecret(
        alias: String,
        wrapFileName: String,
        instanceId: ByteArray
    ): ByteArray {
        val ks = loadKeyStore()
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
            if (loadKeyStore().containsAlias(alias)) {
                throw ProviderException("AndroidKeyStore failed to delete existing alias $alias")
            }
        }
        val secretKey = generateHardwareAesKey(alias)
        val rawSecret = ByteArray(SECRET_BYTES)
        rng.nextBytes(rawSecret)
        if (rawSecret.all { it == 0.toByte() }) {
            rawSecret[0] = 0x5D.toByte()
        }

        val cipher = Cipher.getInstance(AES_GCM_NOPADDING)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        cipher.updateAAD(buildAadV2(alias, instanceId))
        val iv = cipher.iv
        val ct = cipher.doFinal(rawSecret)

        // Versioned v2 envelope: [0x02][iv_len][instance_id_32B][iv][ct_with_tag]
        val packet = ByteArray(2 + INSTANCE_ID_BYTES + iv.size + ct.size)
        packet[0] = WRAP_VERSION_V2
        packet[1] = iv.size.toByte()
        System.arraycopy(instanceId, 0, packet, 2, INSTANCE_ID_BYTES)
        System.arraycopy(iv, 0, packet, 2 + INSTANCE_ID_BYTES, iv.size)
        System.arraycopy(ct, 0, packet, 2 + INSTANCE_ID_BYTES + iv.size, ct.size)

        writeSyncedFile(File(enclaveDir, wrapFileName), packet)
        return rawSecret
    }

    private fun unwrapSecretBytes(alias: String, wrapFileName: String): ByteArray? {
        return try {
            val file = File(enclaveDir, wrapFileName)
            if (!file.isFile) return null
            val packet = file.readBytes()
            if (packet.isEmpty()) return null

            val ks = loadKeyStore()
            val entry = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry ?: return null

            val (iv, ct, aad) = if (packet[0] == WRAP_VERSION_V2) {
                if (packet.size < 2 + INSTANCE_ID_BYTES + GCM_IV_BYTES + 16 + SECRET_BYTES) {
                    return null
                }
                val ivLen = packet[1].toInt() and 0xFF
                val ctOffset = 2 + INSTANCE_ID_BYTES + ivLen
                if (ivLen <= 0 || ctOffset >= packet.size) return null

                val packetInstanceId = packet.copyOfRange(2, 2 + INSTANCE_ID_BYTES)
                val expectedInstanceId = loadExistingInstanceId()
                if (expectedInstanceId != null && !MessageDigest.isEqual(packetInstanceId, expectedInstanceId)) {
                    return null
                }
                val parsedIv = packet.copyOfRange(2 + INSTANCE_ID_BYTES, ctOffset)
                val parsedCt = packet.copyOfRange(ctOffset, packet.size)
                Triple(parsedIv, parsedCt, buildAadV2(alias, packetInstanceId))
            } else {
                // Legacy v1 compatibility (`[iv_len_12][iv][ct_with_tag]`)
                if (packet.size < 1 + GCM_IV_BYTES + 16 + SECRET_BYTES) return null
                val ivLen = packet[0].toInt() and 0xFF
                if (ivLen <= 0 || 1 + ivLen >= packet.size) return null
                val parsedIv = packet.copyOfRange(1, 1 + ivLen)
                val parsedCt = packet.copyOfRange(1 + ivLen, packet.size)
                Triple(parsedIv, parsedCt, buildAadV1Legacy(alias))
            }

            val cipher = Cipher.getInstance(AES_GCM_NOPADDING)
            cipher.init(Cipher.DECRYPT_MODE, entry.secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            val plain = cipher.doFinal(ct)
            if (plain.size != SECRET_BYTES) {
                plain.fill(0)
                null
            } else {
                plain
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun deleteAliasAndShredWrap(alias: String, wrapFileName: String): Boolean {
        val deletedConfirmed = try {
            val ks = loadKeyStore()
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
            !ks.containsAlias(alias) && !loadKeyStore().containsAlias(alias)
        } catch (_: Exception) {
            false
        }
        if (!deletedConfirmed) {
            return false
        }

        val file = File(enclaveDir, wrapFileName)
        if (file.exists()) {
            val len = maxOf(file.length().toInt(), 128)
            val chaff = ByteArray(len)
            rng.nextBytes(chaff)
            runCatching { writeSyncedFile(file, chaff) }
            chaff.fill(0)
            runCatching { file.delete() }
        }
        return true
    }

    private fun generateHardwareAesKey(alias: String): SecretKey {
        if (hasStrongBoxFeature()) {
            try {
                return createAesKeyInternal(alias, requestStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fall through cleanly to hardware TEE
            } catch (_: ProviderException) {
                // Fall through cleanly to hardware TEE
            }
        }
        return createAesKeyInternal(alias, requestStrongBox = false)
    }

    private fun createAesKeyInternal(alias: String, requestStrongBox: Boolean): SecretKey {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUnlockedDeviceRequired(true)
            .setUserAuthenticationRequired(false)
            .setIsStrongBoxBacked(requestStrongBox)
            .build()
        kg.init(spec)
        return kg.generateKey()
    }

    private fun queryKeySecurityLevel(ks: KeyStore, alias: String): SiliconSecurityTier? {
        return try {
            val entry = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry ?: return null
            val factory = SecretKeyFactory.getInstance(entry.secretKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(entry.secretKey, KeyInfo::class.java) as KeyInfo
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> SiliconSecurityTier.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> SiliconSecurityTier.HARDWARE_TEE
                else -> SiliconSecurityTier.KEYSTORE_FALLBACK
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun hasStrongBoxFeature(): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun buildAadV1Legacy(alias: String): ByteArray =
        "stronghold.android.enclave.v1:$alias".encodeToByteArray()

    private fun buildAadV2(alias: String, instanceId: ByteArray): ByteArray {
        val prefix = "stronghold.android.enclave.v2:$alias:".encodeToByteArray()
        val aad = ByteArray(prefix.size + instanceId.size)
        System.arraycopy(prefix, 0, aad, 0, prefix.size)
        System.arraycopy(instanceId, 0, aad, prefix.size, instanceId.size)
        return aad
    }

    private fun writeSyncedFile(target: File, data: ByteArray) {
        val suffix = ByteArray(6).also(rng::nextBytes).joinToString("") { "%02x".format(it) }
        val tmp = File(target.parentFile, "${target.name}.tmp.$suffix")
        FileOutputStream(tmp).use { fos ->
            fos.write(data)
            fos.flush()
            fos.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            FileOutputStream(target).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            tmp.delete()
        }
    }
}

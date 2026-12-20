package com.autumnpartials.apchat.bridge

import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

enum class HardwareSecurityLevel {
    StrongBox,
    TrustedEnvironment,
    SoftwareRejected
}

data class HardwareKeyResult(
    val alias: String,
    val realm: String,
    val securityLevel: HardwareSecurityLevel,
    val publicKeySpkiDer: ByteArray,
    val publicKeySec1: ByteArray,
    val deviceId: ByteArray
)

/**
 * Pure Kotlin codec for canonical ECDSA P-256 ASN.1 DER -> raw 64 B (`r || s`) conversion
 * with strict DER canonicity and Low-S normalization (`s <= n/2`).
 */
object EcDsaDerCodec {
    val P256_ORDER: BigInteger = BigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        16
    )
    val P256_HALF_ORDER: BigInteger = P256_ORDER.shiftRight(1)

    fun derToRaw64(derSignature: ByteArray, normalizeLowS: Boolean = true): ByteArray {
        require(derSignature.size >= 8) { "DER signature too short" }
        var idx = 0
        require(derSignature[idx++].toInt() == 0x30) { "Missing ASN.1 SEQUENCE (0x30)" }

        val seqLenByte = derSignature[idx++].toInt() and 0xFF
        require((seqLenByte and 0x80) == 0 && seqLenByte in 6..70) {
            "Non-canonical ASN.1 SEQUENCE length for P-256: $seqLenByte"
        }
        require(idx + seqLenByte == derSignature.size) { "ASN.1 SEQUENCE length mismatch" }

        val (r, nextAfterR) = readDerInteger(derSignature, idx)
        val (sRaw, endIdx) = readDerInteger(derSignature, nextAfterR)
        require(endIdx == derSignature.size) { "Trailing bytes after (r, s) in DER signature" }

        require(r.signum() > 0 && r < P256_ORDER) { "r out of P-256 range" }
        require(sRaw.signum() > 0 && sRaw < P256_ORDER) { "s out of P-256 range" }

        val s = if (normalizeLowS && sRaw > P256_HALF_ORDER) {
            P256_ORDER.subtract(sRaw)
        } else {
            sRaw
        }

        val out = ByteArray(64)
        writeUnsigned32(r, out, 0)
        writeUnsigned32(s, out, 32)
        return out
    }

    private fun readDerInteger(buf: ByteArray, start: Int): Pair<BigInteger, Int> {
        require(start + 2 <= buf.size) { "Unexpected EOF before ASN.1 INTEGER" }
        require(buf[start].toInt() == 0x02) { "Expected ASN.1 INTEGER tag (0x02)" }
        val len = buf[start + 1].toInt() and 0xFF
        require(len in 1..33 && start + 2 + len <= buf.size) {
            "Invalid ASN.1 INTEGER length: $len"
        }
        val slice = buf.copyOfRange(start + 2, start + 2 + len)
        require((slice[0].toInt() and 0x80) == 0) { "Negative ASN.1 INTEGER forbidden" }
        if (len > 1 && slice[0].toInt() == 0x00) {
            require((slice[1].toInt() and 0x80) != 0) {
                "Non-canonical ASN.1 INTEGER leading zero padding"
            }
        }
        return BigInteger(1, slice) to (start + 2 + len)
    }

    internal fun writeUnsigned32(value: BigInteger, dst: ByteArray, dstOffset: Int) {
        require(value.signum() >= 0) { "Negative value forbidden" }
        val raw = value.toByteArray()
        val srcOffset = if (raw.size > 32 && raw[0].toInt() == 0) raw.size - 32 else 0
        val copyLen = raw.size - srcOffset
        require(copyLen <= 32) { "Value exceeds 32 bytes" }
        val pad = 32 - copyLen
        System.arraycopy(raw, srcOffset, dst, dstOffset + pad, copyLen)
    }
}

/**
 * Hardware-backed Android Keystore P-256 + AES-256-GCM adapter (minSdk 31+) with fail-closed policy:
 * - Two separate hardware EC P-256 keys (`PURPOSE_SIGN` and `PURPOSE_AGREE_KEY`) in StrongBox / TEE.
 * - Atomic `master.wrap` persistence (`temp file` + `0600` + `fsync` + `ATOMIC_MOVE` + parent dir `fsync`)
 *   using hardware-backed AES-256-GCM `ap.<realm>.core.master.kek` (C-05, M-28).
 * - UTF-8 `ByteArray` `keyStoreNameUtf8()` callback for JNI (L-34).
 */
class AndroidKeystoreAdapter(
    private val realm: String
) {
    init {
        require(realm == "apchat" || realm == "apssh") {
            "Unsupported realm '$realm'"
        }
    }

    @Volatile
    private var resolvedSecurityLevel: HardwareSecurityLevel = HardwareSecurityLevel.TrustedEnvironment

    private val masterWrapLock = Any()

    fun primaryAlias(): String = "ap.$realm.device.ecdsa_p256.primary"

    fun agreementAlias(): String = "ap.$realm.device.ecdh_p256.agreement"

    fun coreMasterKekAlias(): String = "ap.$realm.core.master.kek"

    fun supportsHardwareKeyAgreement(): Boolean = true

    fun ensureBothKeysReady(): Pair<HardwareKeyResult, HardwareKeyResult> {
        val signing = generateOrLoadHardwareKey()
        val agreement = generateOrLoadAgreementKey()
        return signing to agreement
    }

    fun generateOrLoadHardwareKey(): HardwareKeyResult =
        loadOrCreateEcKey(primaryAlias(), KeyProperties.PURPOSE_SIGN)

    fun generateOrLoadAgreementKey(): HardwareKeyResult =
        loadOrCreateEcKey(agreementAlias(), KeyProperties.PURPOSE_AGREE_KEY)

    private fun loadOrCreateEcKey(alias: String, purposes: Int): HardwareKeyResult {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val level: HardwareSecurityLevel
        val ecPub: ECPublicKey
        if (!ks.containsAlias(alias)) {
            level = generateKeyFailClosed(alias, purposes)
            val cert = ks.getCertificate(alias)
                ?: throw SecurityException("Missing certificate for alias $alias")
            ecPub = cert.publicKey as? ECPublicKey
                ?: throw SecurityException("Public key for alias $alias is not ECPublicKey")
        } else {
            val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: throw SecurityException("Alias $alias is not PrivateKeyEntry")
            level = verifyHardwareBackingFailClosed(ks, alias, entry.privateKey)
            ecPub = entry.certificate.publicKey as? ECPublicKey
                ?: throw SecurityException("Public key for alias $alias is not ECPublicKey")
        }
        resolvedSecurityLevel = level
        val sec1 = encodeSec1Uncompressed65(ecPub)
        return HardwareKeyResult(
            alias = alias,
            realm = realm,
            securityLevel = level,
            publicKeySpkiDer = ecPub.encoded,
            publicKeySec1 = sec1,
            deviceId = canonicalDeviceIdFromSec1(sec1)
        )
    }

    // ---- Callbacks invoked from C++ JNI (ap_device_keys_callbacks) ----

    fun signingPublicKeySec1(): ByteArray = generateOrLoadHardwareKey().publicKeySec1

    fun agreementPublicKeySec1(): ByteArray = generateOrLoadAgreementKey().publicKeySec1

    fun signDer(payload: ByteArray): ByteArray {
        val alias = primaryAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            generateOrLoadHardwareKey()
        }
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw SecurityException("Signing key $alias not found in Android Keystore")
        verifyHardwareBackingFailClosed(ks, alias, privateKey)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(payload)
        return sig.sign()
    }

    fun agreeX(peerPublicKeySec1: ByteArray): ByteArray {
        require(peerPublicKeySec1.size == 65 && peerPublicKeySec1[0] == 0x04.toByte()) {
            "Invalid 65B SEC1 P-256 public key"
        }
        val alias = agreementAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            generateOrLoadAgreementKey()
        }
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw SecurityException("Agreement key $alias not found in Android Keystore")
        verifyHardwareBackingFailClosed(ks, alias, privateKey)

        val peerKey = decodeSec1PublicKey(peerPublicKeySec1)
        val ka = KeyAgreement.getInstance("ECDH", ANDROID_KEYSTORE)
        ka.init(privateKey)
        ka.doPhase(peerKey, true)
        val sharedSecret = ka.generateSecret()
        require(sharedSecret.size == 32) {
            "Unexpected ECDH P-256 secret length: ${sharedSecret.size}"
        }
        return sharedSecret
    }

    fun keyStoreName(): String {
        runCatching { ensureBothKeysReady() }
        return when (resolvedSecurityLevel) {
            HardwareSecurityLevel.StrongBox -> "android_strongbox"
            HardwareSecurityLevel.TrustedEnvironment -> "android_keystore"
            HardwareSecurityLevel.SoftwareRejected -> "android_keystore"
        }
    }

    /** L-34: UTF-8 `ByteArray` variant for JNI without `GetStringUTFChars`. */
    fun keyStoreNameUtf8(): ByteArray = keyStoreName().toByteArray(Charsets.UTF_8)

    fun deleteKeys(): Int {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val sigAlias = primaryAlias()
            if (ks.containsAlias(sigAlias)) {
                ks.deleteEntry(sigAlias)
            }
            val agrAlias = agreementAlias()
            if (ks.containsAlias(agrAlias)) {
                ks.deleteEntry(agrAlias)
            }
            if (!ks.containsAlias(sigAlias) && !ks.containsAlias(agrAlias)) 0 else 9
        } catch (_: Throwable) {
            9 // AP_DEVICE
        }
    }

    // ---- Atomic hardware-wrapped local DB master key (master.wrap · C-05, M-28) ----

    /**
     * Loads or generates the 32B local DB master key wrapped by hardware-backed AES-256-GCM
     * (`ap.<realm>.core.master.kek`), writing `master.wrap` atomically (`temp file` + `0600` +
     * `fsync` + `ATOMIC_MOVE`). Fails closed (`SecurityException`) if an existing `master.wrap`
     * is truncated, corrupted, or tampered — NEVER silently overwrites an existing `master.wrap`!
     */
    fun loadOrCreateWrappedMasterKeyHex(storeDir: File): ByteArray = synchronized(masterWrapLock) {
        ensurePrivateDir0700(storeDir)
        val wrapFile = File(storeDir, MASTER_WRAP_NAME)
        val kek = loadOrCreateCoreMasterKekFailClosed()

        val rawKey = ByteArray(32)
        try {
            if (wrapFile.exists()) {
                val blob = wrapFile.readBytes()
                if (isVersionedWrapBlob(blob)) {
                    val header = blob.copyOfRange(0, WRAP_HEADER_LEN)
                    val iv = blob.copyOfRange(WRAP_HEADER_LEN, WRAP_HEADER_LEN + GCM_IV_LEN)
                    val ct = blob.copyOfRange(WRAP_HEADER_LEN + GCM_IV_LEN, blob.size)
                    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    cipher.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(GCM_TAG_BITS, iv))
                    cipher.updateAAD(buildMasterWrapAad(header))
                    val plain = cipher.doFinal(ct)
                    try {
                        if (plain.size != 32) {
                            throw SecurityException("Invalid unwrapped DB master key size")
                        }
                        System.arraycopy(plain, 0, rawKey, 0, 32)
                    } finally {
                        Arrays.fill(plain, 0.toByte())
                    }
                } else if (blob.size == GCM_IV_LEN + 32 + 16) {
                    // Legacy 60-byte unheadered master.wrap -> decrypt fail-closed & upgrade atomically to v1
                    val iv = blob.copyOfRange(0, GCM_IV_LEN)
                    val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
                    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    cipher.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(GCM_TAG_BITS, iv))
                    val plain = cipher.doFinal(ct)
                    try {
                        if (plain.size != 32) {
                            throw SecurityException("Invalid legacy DB master key size")
                        }
                        System.arraycopy(plain, 0, rawKey, 0, 32)
                    } finally {
                        Arrays.fill(plain, 0.toByte())
                    }
                    writeEncryptedMasterWrapAtomic(wrapFile, kek, rawKey)
                } else {
                    throw SecurityException("Fail-closed: corrupted master.wrap header or size")
                }
            } else {
                SecureRandom().nextBytes(rawKey)
                writeEncryptedMasterWrapAtomic(wrapFile, kek, rawKey)
            }
            return bytesToHexUtf8(rawKey)
        } catch (e: SecurityException) {
            throw e
        } catch (e: Exception) {
            throw SecurityException("Fail-closed: unable to unwrap local DB master key", e)
        } finally {
            Arrays.fill(rawKey, 0.toByte())
        }
    }

    /**
     * Shreds `master.wrap` with zeros + `fsync` + `delete()` and deletes `ap.<realm>.core.master.kek`
     * from Android Keystore. Returns `true` only when verified deleted (H-21).
     */
    fun deleteWrappedMasterKey(storeDir: File): Boolean = synchronized(masterWrapLock) {
        val wrapFile = File(storeDir, MASTER_WRAP_NAME)
        val fileOk = shredAndDeleteFile(wrapFile)
        val ksOk = try {
            val alias = coreMasterKekAlias()
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
            !ks.containsAlias(alias)
        } catch (_: Throwable) {
            false
        }
        fileOk && ksOk
    }

    private fun writeEncryptedMasterWrapAtomic(wrapFile: File, kek: SecretKey, rawKey32: ByteArray) {
        val header = byteArrayOf(
            WRAP_MAGIC[0],
            WRAP_MAGIC[1],
            WRAP_MAGIC[2],
            WRAP_MAGIC[3],
            WRAP_VERSION,
            GCM_IV_LEN.toByte()
        )
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, kek)
        val iv = cipher.iv
        require(iv != null && iv.size == GCM_IV_LEN) { "Invalid AES-GCM IV length" }
        cipher.updateAAD(buildMasterWrapAad(header))
        val ct = cipher.doFinal(rawKey32)

        val payload = ByteArray(header.size + iv.size + ct.size)
        System.arraycopy(header, 0, payload, 0, header.size)
        System.arraycopy(iv, 0, payload, header.size, iv.size)
        System.arraycopy(ct, 0, payload, header.size + iv.size, ct.size)
        writeAtomic0600(wrapFile, payload)
    }

    private fun isVersionedWrapBlob(blob: ByteArray): Boolean {
        if (blob.size != WRAP_HEADER_LEN + GCM_IV_LEN + 32 + 16) return false
        for (i in WRAP_MAGIC.indices) {
            if (blob[i] != WRAP_MAGIC[i]) return false
        }
        return blob[4] == WRAP_VERSION && (blob[5].toInt() and 0xFF) == GCM_IV_LEN
    }

    private fun buildMasterWrapAad(header: ByteArray): ByteArray =
        header + coreMasterKekAlias().toByteArray(Charsets.UTF_8)

    private fun loadOrCreateCoreMasterKekFailClosed(): SecretKey {
        val alias = coreMasterKekAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = if (ks.containsAlias(alias)) {
            ks.getKey(alias, null) as? SecretKey
        } else {
            null
        }
        if (existing != null) {
            verifyHardwareSecretKeyFailClosed(ks, alias, existing)
            return existing
        }
        val generated = try {
            generateCoreMasterKekWithSpec(alias, useStrongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generateCoreMasterKekWithSpec(alias, useStrongBox = false)
        }
        verifyHardwareSecretKeyFailClosed(ks, alias, generated)
        return generated
    }

    private fun generateCoreMasterKekWithSpec(alias: String, useStrongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(useStrongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(spec)
        return gen.generateKey()
    }

    private fun verifyHardwareSecretKeyFailClosed(ks: KeyStore, alias: String, key: SecretKey) {
        val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
        val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        val isHardware = info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        if (!isHardware) {
            runCatching { ks.deleteEntry(alias) }
            throw SecurityException(
                "Fail-closed: Android Keystore AES-256-GCM key $alias is not hardware-backed (StrongBox/TEE)."
            )
        }
    }

    private fun generateKeyFailClosed(alias: String, purposes: Int): HardwareSecurityLevel {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        try {
            generateWithSpec(alias, purposes, useStrongBox = true)
            val key = ks.getKey(alias, null) as PrivateKey
            return verifyHardwareBackingFailClosed(ks, alias, key)
        } catch (_: StrongBoxUnavailableException) {
        }

        generateWithSpec(alias, purposes, useStrongBox = false)
        val key = ks.getKey(alias, null) as PrivateKey
        return verifyHardwareBackingFailClosed(ks, alias, key)
    }

    private fun generateWithSpec(alias: String, purposes: Int, useStrongBox: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setIsStrongBoxBacked(useStrongBox)
        if ((purposes and KeyProperties.PURPOSE_SIGN) != 0) {
            builder.setDigests(KeyProperties.DIGEST_SHA256)
        }
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    private fun verifyHardwareBackingFailClosed(
        ks: KeyStore,
        alias: String,
        privateKey: PrivateKey
    ): HardwareSecurityLevel {
        val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
        val info = factory.getKeySpec(privateKey, KeyInfo::class.java)

        val level = when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.StrongBox
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TrustedEnvironment
            else -> HardwareSecurityLevel.SoftwareRejected
        }

        if (level == HardwareSecurityLevel.SoftwareRejected) {
            runCatching { ks.deleteEntry(alias) }
            throw SecurityException(
                "Fail-closed: device does not provide hardware-backed P-256 Keystore (StrongBox/TEE)."
            )
        }
        return level
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val MASTER_WRAP_NAME = "master.wrap"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val GCM_IV_LEN = 12
        private const val WRAP_VERSION: Byte = 1
        private const val WRAP_HEADER_LEN = 6
        private val WRAP_MAGIC = "APMW".toByteArray(Charsets.US_ASCII)
        private val DEVICE_ID_DOMAIN = "ap-device/1".toByteArray(Charsets.US_ASCII)

        fun ensurePrivateDir0700(dir: File): File {
            if (!dir.exists() && !dir.mkdirs() && !dir.exists()) {
                throw SecurityException("Unable to create private directory")
            }
            runCatching { Os.chmod(dir.absolutePath, 448) } // 0700
            return dir
        }

        fun writeAtomic0600(target: File, payload: ByteArray) {
            val dir = target.parentFile ?: throw SecurityException("Missing parent directory")
            ensurePrivateDir0700(dir)
            val tmp = File(dir, "${target.name}.tmp.${Process.myPid()}.${Thread.currentThread().id}")
            try {
                FileOutputStream(tmp).use { fos ->
                    runCatching { Os.chmod(tmp.absolutePath, 384) } // 0600
                    fos.write(payload)
                    fos.flush()
                    fos.fd.sync()
                }
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
                runCatching { Os.chmod(target.absolutePath, 384) } // 0600
                fsyncDirBestEffort(dir)
            } catch (t: Throwable) {
                runCatching { tmp.delete() }
                throw t
            }
        }

        fun shredAndDeleteFile(target: File): Boolean {
            if (!target.exists()) return true
            return try {
                val len = target.length().coerceIn(32L, 65_536L).toInt()
                val zeros = ByteArray(len)
                runCatching {
                    FileOutputStream(target).use { fos ->
                        fos.write(zeros)
                        fos.flush()
                        fos.fd.sync()
                    }
                }
                val deleted = target.delete() || !target.exists()
                target.parentFile?.let { fsyncDirBestEffort(it) }
                deleted
            } catch (_: Throwable) {
                false
            }
        }

        private fun fsyncDirBestEffort(dir: File) {
            var fd: java.io.FileDescriptor? = null
            try {
                fd = Os.open(dir.absolutePath, OsConstants.O_RDONLY, 0)
                Os.fsync(fd)
            } catch (_: Throwable) {
            } finally {
                if (fd != null) {
                    runCatching { Os.close(fd) }
                }
            }
        }

        private fun bytesToHexUtf8(bytes: ByteArray): ByteArray {
            val hexChars = "0123456789abcdef".toByteArray(Charsets.US_ASCII)
            val out = ByteArray(bytes.size * 2)
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                out[i * 2] = hexChars[v ushr 4]
                out[i * 2 + 1] = hexChars[v and 0x0F]
            }
            return out
        }

        fun encodeSec1Uncompressed65(ecPublicKey: ECPublicKey): ByteArray {
            val sec1 = ByteArray(65)
            sec1[0] = 0x04
            EcDsaDerCodec.writeUnsigned32(ecPublicKey.w.affineX, sec1, 1)
            EcDsaDerCodec.writeUnsigned32(ecPublicKey.w.affineY, sec1, 33)
            return sec1
        }

        fun decodeSec1PublicKey(sec1: ByteArray): ECPublicKey {
            require(sec1.size == 65 && sec1[0] == 0x04.toByte()) {
                "Expected 65B uncompressed SEC1 P-256 point"
            }
            val x = BigInteger(1, sec1.copyOfRange(1, 33))
            val y = BigInteger(1, sec1.copyOfRange(33, 65))
            val params = AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec("secp256r1"))
            }.getParameterSpec(ECParameterSpec::class.java)
            val spec = ECPublicKeySpec(ECPoint(x, y), params)
            return KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
        }

        fun canonicalDeviceIdFromSec1(sec1: ByteArray): ByteArray {
            require(sec1.size == 65 && sec1[0] == 0x04.toByte()) {
                "Invalid 65B SEC1 key"
            }
            val md = MessageDigest.getInstance("SHA-256")
            md.update(DEVICE_ID_DOMAIN)
            md.update(0x00)
            md.update(sec1)
            return md.digest()
        }

        fun canonicalDeviceId(ecPublicKey: ECPublicKey): ByteArray =
            canonicalDeviceIdFromSec1(encodeSec1Uncompressed65(ecPublicKey))
    }
}

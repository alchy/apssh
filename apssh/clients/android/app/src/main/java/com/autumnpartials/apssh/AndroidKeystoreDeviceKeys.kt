package com.autumnpartials.apssh

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement

enum class ApsshHardwareSecurityLevel(val storeName: String, val uiLabel: String) {
    StrongBox("android_strongbox", "Android StrongBox (P-256)"),
    TrustedEnvironment("android_keystore", "Android TEE (P-256)"),
    SoftwareRejected("software_rejected", "Odmítnuto")
}

/**
 * Hardwarove klice zarizeni v Android Keystore P-256 pro realm `apssh` (minSdk 31+):
 * - Striktne oddelene od realmu `apchat` (`ap.apssh.device.ecdsa_p256.primary` a `ap.apssh.device.ecdh_p256.agreement`).
 * - Generuje dva oddelene EC P-256 klice (StrongBox s fallbackem na TEE, fail-closed kontrola KeyInfo.securityLevel):
 *   1. Podpisovy klic (`PURPOSE_SIGN`, `DIGEST_SHA256`)
 *   2. Dohodovy klic (`PURPOSE_AGREE_KEY`, ECDH pres `KeyAgreement.getInstance("ECDH", "AndroidKeyStore")`)
 * - Poskytuje metody volane primo z `apssh_jni.cpp` pres `ap_device_keys_callbacks`.
 */
class AndroidKeystoreDeviceKeys {

    @Volatile
    private var resolvedLevel: ApsshHardwareSecurityLevel = ApsshHardwareSecurityLevel.TrustedEnvironment

    fun signingAlias(): String = SIGNING_ALIAS

    fun agreementAlias(): String = AGREEMENT_ALIAS

    fun securityLevel(): ApsshHardwareSecurityLevel = resolvedLevel

    /** Zajisti existenci obou oddelenych HW P-256 klicu v Android Keystore a vrati kanonicke 32B device_id. */
    fun ensureKeysReadyAndGetDeviceId(): ByteArray {
        val signingSec1 = loadOrCreateEcKeySec1(SIGNING_ALIAS, KeyProperties.PURPOSE_SIGN)
        loadOrCreateEcKeySec1(AGREEMENT_ALIAS, KeyProperties.PURPOSE_AGREE_KEY)
        return canonicalDeviceIdFromSec1(signingSec1)
    }

    // ---- Callbacky volane z C++ JNI (ap_device_keys_callbacks) ----

    /** Verejny podpisovy klic P-256 (65 B SEC1 uncompressed: 0x04 || X || Y). */
    fun signingPublicKeySec1(): ByteArray =
        loadOrCreateEcKeySec1(SIGNING_ALIAS, KeyProperties.PURPOSE_SIGN)

    /** Verejny dohodovy klic P-256 (65 B SEC1 uncompressed: 0x04 || X || Y). */
    fun agreementPublicKeySec1(): ByteArray =
        loadOrCreateEcKeySec1(AGREEMENT_ALIAS, KeyProperties.PURPOSE_AGREE_KEY)

    /**
     * Podpis ECDSA-P256-SHA256 v Android Keystore (vraci ASN.1 DER; C++ jej prevadi pres
     * `ap_p256_der_to_raw64` na kanonicky 64B Low-S r || s).
     */
    fun signDer(payload: ByteArray): ByteArray {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(SIGNING_ALIAS)) {
            loadOrCreateEcKeySec1(SIGNING_ALIAS, KeyProperties.PURPOSE_SIGN)
        }
        val privateKey = ks.getKey(SIGNING_ALIAS, null) as? PrivateKey
            ?: throw SecurityException("Podpisovy klic $SIGNING_ALIAS nebyl nalezen v Android Keystore")
        verifyHardwareFailClosed(ks, SIGNING_ALIAS, privateKey)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(payload)
        return sig.sign()
    }

    /**
     * Skutecne hardwarove ECDH P-256 pres `KeyAgreement.getInstance("ECDH", "AndroidKeyStore")`.
     * Prijima 65 B SEC1 verejny klic protejsku a vraci 32 B souradnici X.
     */
    fun agreeX(peerPublicKeySec1: ByteArray): ByteArray {
        require(peerPublicKeySec1.size == 65 && peerPublicKeySec1[0] == 0x04.toByte()) {
            "Neplatny 65B SEC1 verejny klic P-256"
        }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(AGREEMENT_ALIAS)) {
            loadOrCreateEcKeySec1(AGREEMENT_ALIAS, KeyProperties.PURPOSE_AGREE_KEY)
        }
        val privateKey = ks.getKey(AGREEMENT_ALIAS, null) as? PrivateKey
            ?: throw SecurityException("Dohodovy klic $AGREEMENT_ALIAS nebyl nalezen v Android Keystore")
        verifyHardwareFailClosed(ks, AGREEMENT_ALIAS, privateKey)

        val peerKey = decodeSec1PublicKey(peerPublicKeySec1)
        val ka = KeyAgreement.getInstance("ECDH", ANDROID_KEYSTORE)
        ka.init(privateKey)
        ka.doPhase(peerKey, true)
        val secret = ka.generateSecret()
        require(secret.size == 32) {
            "Neocekavana delka ECDH P-256 tajemstvi: ${secret.size}"
        }
        return secret
    }

    /** Jmeno HW uloziste pro `ap_device_keys_callbacks.key_store_name`. */
    fun keyStoreName(): String {
        runCatching { ensureKeysReadyAndGetDeviceId() }
        return resolvedLevel.storeName
    }

    /** Smaze oba HW klice realmu `apssh` (podpisovy i dohodovy). Vraci 0 (`AP_OK`) pri uspechu. */
    fun deleteKeys(): Int {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(SIGNING_ALIAS)) {
                ks.deleteEntry(SIGNING_ALIAS)
            }
            if (ks.containsAlias(AGREEMENT_ALIAS)) {
                ks.deleteEntry(AGREEMENT_ALIAS)
            }
            0
        } catch (_: Throwable) {
            9 // AP_DEVICE
        }
    }

    private fun loadOrCreateEcKeySec1(alias: String, purposes: Int): ByteArray {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            try {
                generateWithSpec(alias, purposes, useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                generateWithSpec(alias, purposes, useStrongBox = false)
            }
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw SecurityException("Alias $alias neni PrivateKeyEntry")
        resolvedLevel = verifyHardwareFailClosed(ks, alias, entry.privateKey)
        val ecPub = entry.certificate.publicKey as? ECPublicKey
            ?: throw SecurityException("Verejny klic pro alias $alias neni ECPublicKey")
        return encodeSec1Uncompressed65(ecPub)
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

    private fun verifyHardwareFailClosed(
        ks: KeyStore,
        alias: String,
        key: PrivateKey
    ): ApsshHardwareSecurityLevel {
        val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            .getKeySpec(key, KeyInfo::class.java)
        val level = when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> ApsshHardwareSecurityLevel.StrongBox
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> ApsshHardwareSecurityLevel.TrustedEnvironment
            else -> ApsshHardwareSecurityLevel.SoftwareRejected
        }
        if (level == ApsshHardwareSecurityLevel.SoftwareRejected) {
            try {
                ks.deleteEntry(alias)
            } catch (_: Throwable) {
            }
            throw SecurityException(
                "Fail-closed: zarizeni neposkytuje hardwarovy P-256 Android Keystore (StrongBox/TEE)."
            )
        }
        return level
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val REALM = "apssh"
        const val SIGNING_ALIAS = "ap.$REALM.device.ecdsa_p256.primary"
        const val AGREEMENT_ALIAS = "ap.$REALM.device.ecdh_p256.agreement"
        private val DEVICE_ID_DOMAIN = "ap-device/1".toByteArray(Charsets.US_ASCII)

        internal fun writeUnsigned32(value: BigInteger, dst: ByteArray, dstOffset: Int) {
            require(value.signum() >= 0) { "Zaporna hodnota neni povolena" }
            val raw = value.toByteArray()
            val srcOffset = if (raw.size > 32 && raw[0].toInt() == 0) raw.size - 32 else 0
            val copyLen = raw.size - srcOffset
            require(copyLen <= 32) { "Hodnota presahuje 32 bajtu" }
            val pad = 32 - copyLen
            System.arraycopy(raw, srcOffset, dst, dstOffset + pad, copyLen)
        }

        fun encodeSec1Uncompressed65(ecPublicKey: ECPublicKey): ByteArray {
            val sec1 = ByteArray(65)
            sec1[0] = 0x04
            writeUnsigned32(ecPublicKey.w.affineX, sec1, 1)
            writeUnsigned32(ecPublicKey.w.affineY, sec1, 33)
            return sec1
        }

        fun decodeSec1PublicKey(sec1: ByteArray): ECPublicKey {
            require(sec1.size == 65 && sec1[0] == 0x04.toByte()) {
                "Ocekavan 65B nekomprimovany SEC1 P-256 bod"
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
                "Neplatny 65B SEC1 klic"
            }
            val md = MessageDigest.getInstance("SHA-256")
            md.update(DEVICE_ID_DOMAIN)
            md.update(0x00)
            md.update(sec1)
            return md.digest()
        }
    }
}

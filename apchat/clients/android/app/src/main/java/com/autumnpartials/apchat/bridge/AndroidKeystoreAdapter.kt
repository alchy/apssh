package com.autumnpartials.apchat.bridge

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
 * Cisty Kotlin kodek pro kanonicky prevod ECDSA P-256 ASN.1 DER podpisu -> raw 64 B (r || s)
 * vcetne striktni DER kanonicnosti (H3) a Low-S normalizace (s <= n/2) dle protokolu ap.
 */
object EcDsaDerCodec {
    // Rad krivky NIST P-256 (secp256r1)
    val P256_ORDER: BigInteger = BigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        16
    )
    val P256_HALF_ORDER: BigInteger = P256_ORDER.shiftRight(1)

    /**
     * Prevede striktne kanonickou ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
     * na kanonickych 64 bajtu (32 B r || 32 B s) s vynucenou Low-S normalizaci.
     */
    fun derToRaw64(derSignature: ByteArray, normalizeLowS: Boolean = true): ByteArray {
        require(derSignature.size >= 8) { "DER podpis je prilis kratky" }
        var idx = 0
        require(derSignature[idx++].toInt() == 0x30) { "Chybi ASN.1 SEQUENCE (0x30)" }

        // H3: Pro P-256 je platna delka SEQUENCE vzdy short-form 6..70 bajtu (zadny long-form 0x81).
        val seqLenByte = derSignature[idx++].toInt() and 0xFF
        require((seqLenByte and 0x80) == 0 && seqLenByte in 6..70) {
            "Nekanonicka delka ASN.1 SEQUENCE pro P-256: $seqLenByte"
        }
        require(idx + seqLenByte == derSignature.size) { "Delka ASN.1 SEQUENCE neodpovida velikosti pole" }

        val (r, nextAfterR) = readDerInteger(derSignature, idx)
        val (sRaw, endIdx) = readDerInteger(derSignature, nextAfterR)
        require(endIdx == derSignature.size) { "Nadbytecna data za (r, s) v DER podpisu" }

        require(r.signum() > 0 && r < P256_ORDER) { "r mimo platny rozsah P-256" }
        require(sRaw.signum() > 0 && sRaw < P256_ORDER) { "s mimo platny rozsah P-256" }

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
        require(start + 2 <= buf.size) { "Neocekavany konec pred ASN.1 INTEGER" }
        require(buf[start].toInt() == 0x02) { "Ocekavan tag ASN.1 INTEGER (0x02)" }
        val len = buf[start + 1].toInt() and 0xFF
        require(len in 1..33 && start + 2 + len <= buf.size) {
            "Neplatna delka ASN.1 INTEGER: $len"
        }
        val slice = buf.copyOfRange(start + 2, start + 2 + len)
        // Odmitneme zaporny DER integer (MSB == 1 bez predrazene 0x00)
        require((slice[0].toInt() and 0x80) == 0) { "Zaporny ASN.1 INTEGER neni povolen" }
        // H3: Vedouci 0x00 bajt je povolen VYHRADNE tehdy, kdyz nasledujici bajt ma nastaveny MSB (0x80).
        if (len > 1 && slice[0].toInt() == 0x00) {
            require((slice[1].toInt() and 0x80) != 0) {
                "Nekanonicky padding ASN.1 INTEGER"
            }
        }
        return BigInteger(1, slice) to (start + 2 + len)
    }

    internal fun writeUnsigned32(value: BigInteger, dst: ByteArray, dstOffset: Int) {
        require(value.signum() >= 0) { "Zaporna hodnota neni povolena" }
        val raw = value.toByteArray()
        val srcOffset = if (raw.size > 32 && raw[0].toInt() == 0) raw.size - 32 else 0
        val copyLen = raw.size - srcOffset
        require(copyLen <= 32) { "Hodnota presahuje 32 bajtu" }
        val pad = 32 - copyLen
        System.arraycopy(raw, srcOffset, dst, dstOffset + pad, copyLen)
    }
}

/**
 * Hardwarovy Android Keystore P-256 adapter (minSdk 31+) se StrongBox fallbackem a FAIL-CLOSED politikou:
 * - Generuje DVA oddelene EC P-256 klice v Android Keystore:
 *   1. Podpisovy klic (`ap.<realm>.device.ecdsa_p256.primary`, `PURPOSE_SIGN`, `DIGEST_SHA256`)
 *   2. Dohodovy klic (`ap.<realm>.device.ecdh_p256.agreement`, `PURPOSE_AGREE_KEY`)
 * - Nejprve zkusi StrongBox; pri `StrongBoxUnavailableException` prejde na TEE.
 * - Pokud vysledny klic NENI v StrongBox ani TEE, FAIL-CLOSED: klic ihned smaze a vyhodi SecurityException!
 * - Implementuje vsechny callbacky pro C ABI `ap_device_keys_callbacks` (`signingPublicKeySec1`,
 *   `agreementPublicKeySec1`, `signDer`, `agreeX` pres `KeyAgreement.getInstance("ECDH", "AndroidKeyStore")`,
 *   `deleteKeys`, `keyStoreName`).
 */
class AndroidKeystoreAdapter(
    private val realm: String
) {
    init {
        require(realm == "apchat" || realm == "apssh") {
            "Nepodporovany realm '$realm' (povoleno pouze 'apchat' nebo 'apssh')"
        }
    }

    @Volatile
    private var resolvedSecurityLevel: HardwareSecurityLevel = HardwareSecurityLevel.TrustedEnvironment

    /** Stabilni per-realm alias podpisoveho hardwaroveho klice zarizeni (ECDSA P-256). */
    fun primaryAlias(): String = "ap.$realm.device.ecdsa_p256.primary"

    /** Oddeleny per-realm alias pro hardwarovou dohodu klice ECDH P-256 (API 31+ PURPOSE_AGREE_KEY). */
    fun agreementAlias(): String = "ap.$realm.device.ecdh_p256.agreement"

    /** minSdk = 31 garantuje nativni podporu `KeyProperties.PURPOSE_AGREE_KEY` pro EC P-256. */
    fun supportsHardwareKeyAgreement(): Boolean = true

    /** Zajisti existenci obou oddelenych HW P-256 klicu (podpisoveho i dohodoveho). */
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
                ?: throw SecurityException("Chybi verejny klic pro alias $alias")
            ecPub = cert.publicKey as? ECPublicKey
                ?: throw SecurityException("Verejny klic pro alias $alias neni ECPublicKey")
        } else {
            val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: throw SecurityException("Alias $alias neni PrivateKeyEntry")
            level = verifyHardwareBackingFailClosed(ks, alias, entry.privateKey)
            ecPub = entry.certificate.publicKey as? ECPublicKey
                ?: throw SecurityException("Verejny klic pro alias $alias neni ECPublicKey")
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

    // ---- Callbacky volane z C++ JNI (ap_device_keys_callbacks) ----

    /** Verejny podpisovy klic P-256 jako 65 B SEC1 uncompressed (0x04 || X || Y). */
    fun signingPublicKeySec1(): ByteArray = generateOrLoadHardwareKey().publicKeySec1

    /** Verejny dohodovy klic P-256 jako 65 B SEC1 uncompressed (0x04 || X || Y). */
    fun agreementPublicKeySec1(): ByteArray = generateOrLoadAgreementKey().publicKeySec1

    /**
     * Podepise zpravu podpisovym klicem ECDSA-P256-SHA256 v Android Keystore a vrati ASN.1 DER podpis.
     * Prevod na kanonicky 64B Low-S r || s provadi C++ pres `apchat_v2_p256_der_to_raw64`.
     */
    fun signDer(payload: ByteArray): ByteArray {
        val alias = primaryAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            generateOrLoadHardwareKey()
        }
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw SecurityException("Podpisovy klic $alias nebyl nalezen v Android Keystore")
        verifyHardwareBackingFailClosed(ks, alias, privateKey)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(payload)
        return sig.sign()
    }

    /**
     * Skutecne hardwarove ECDH P-256 pres `KeyAgreement.getInstance("ECDH", "AndroidKeyStore")`.
     * Prijima 65 B SEC1 verejny klic protejsku a vraci 32 B sdilene tajemstvi (souradnice X).
     */
    fun agreeX(peerPublicKeySec1: ByteArray): ByteArray {
        require(peerPublicKeySec1.size == 65 && peerPublicKeySec1[0] == 0x04.toByte()) {
            "Neplatny 65B SEC1 verejny klic P-256"
        }
        val alias = agreementAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            generateOrLoadAgreementKey()
        }
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw SecurityException("Dohodovy klic $alias nebyl nalezen v Android Keystore")
        verifyHardwareBackingFailClosed(ks, alias, privateKey)

        val peerKey = decodeSec1PublicKey(peerPublicKeySec1)
        val ka = KeyAgreement.getInstance("ECDH", ANDROID_KEYSTORE)
        ka.init(privateKey)
        ka.doPhase(peerKey, true)
        val sharedSecret = ka.generateSecret()
        require(sharedSecret.size == 32) {
            "Neocekavana delka ECDH P-256 tajemstvi: ${sharedSecret.size}"
        }
        return sharedSecret
    }

    /** Jmeno HW uloziste klicu pro `ap_device_keys_callbacks.key_store_name`. */
    fun keyStoreName(): String {
        runCatching { ensureBothKeysReady() }
        return when (resolvedSecurityLevel) {
            HardwareSecurityLevel.StrongBox -> "android_strongbox"
            HardwareSecurityLevel.TrustedEnvironment -> "android_keystore"
            HardwareSecurityLevel.SoftwareRejected -> "android_keystore"
        }
    }

    /**
     * Smaze OBA HW klice tohoto realmu (podpisovy i dohodovy) v Android Keystore.
     * Vraci `0` (`AP_OK`) pri uspechu, `9` (`AP_DEVICE`) pri chybe Keystore.
     */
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
            0
        } catch (_: Throwable) {
            9 // AP_DEVICE
        }
    }

    /**
     * Bezpecne smaze konkretni klic z Android Keystore v ramci daneho realmu.
     * Zakazuje krizove mazani klice z jineho realmu.
     */
    fun deleteKey(alias: String): Boolean {
        require(alias.startsWith("ap.$realm.")) {
            "Krizove mazani klice z jineho realmu je zakazano ($alias vs $realm)"
        }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            return false
        }
        ks.deleteEntry(alias)
        return true
    }

    /** Smaze oba HW klice tohoto realmu (podpisovy i dohodovy) pri wipe zarizeni. */
    fun deleteAllRealmKeys() {
        deleteKeys()
    }

    fun signCanonicalRaw64(alias: String, payload: ByteArray): ByteArray {
        require(alias.startsWith("ap.$realm.")) {
            "Krizove pouziti klice z jineho realmu je zakazano ($alias vs $realm)"
        }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw SecurityException("Klic $alias nebyl nalezen v Android Keystore")
        verifyHardwareBackingFailClosed(ks, alias, privateKey)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(payload)
        val der = sig.sign()
        return EcDsaDerCodec.derToRaw64(der, normalizeLowS = true)
    }

    private fun generateKeyFailClosed(alias: String, purposes: Int): HardwareSecurityLevel {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        try {
            generateWithSpec(alias, purposes, useStrongBox = true)
            val key = ks.getKey(alias, null) as PrivateKey
            return verifyHardwareBackingFailClosed(ks, alias, key)
        } catch (_: StrongBoxUnavailableException) {
            // StrongBox neni na zarizeni pritomen -> fallback na TEE s fail-closed overenim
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
            try {
                ks.deleteEntry(alias)
            } catch (_: Throwable) {
            }
            throw SecurityException(
                "Fail-closed: zarizeni neposkytuje hardwarove chraneny P-256 klic (StrongBox/TEE)."
            )
        }
        return level
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val DEVICE_ID_DOMAIN = "ap-device/1".toByteArray(Charsets.US_ASCII)

        fun encodeSec1Uncompressed65(ecPublicKey: ECPublicKey): ByteArray {
            val sec1 = ByteArray(65)
            sec1[0] = 0x04
            EcDsaDerCodec.writeUnsigned32(ecPublicKey.w.affineX, sec1, 1)
            EcDsaDerCodec.writeUnsigned32(ecPublicKey.w.affineY, sec1, 33)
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

        /**
         * Kanonicky vypocet `device_id` presne dle `ithaca-lib/src/ap/secure/fingerprint.cpp`:
         * `SHA-256("ap-device/1\0" || sec1_65B)`, kde `sec1_65B = 0x04 || X(32) || Y(32)`.
         */
        fun canonicalDeviceId(ecPublicKey: ECPublicKey): ByteArray =
            canonicalDeviceIdFromSec1(encodeSec1Uncompressed65(ecPublicKey))
    }
}

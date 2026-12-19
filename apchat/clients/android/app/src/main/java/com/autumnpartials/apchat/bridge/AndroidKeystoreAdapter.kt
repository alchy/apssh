package com.autumnpartials.apchat.bridge

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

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
        require(derSignature.size >= 8) { "DER podpis je příliš krátký" }
        var idx = 0
        require(derSignature[idx++].toInt() == 0x30) { "Chybí ASN.1 SEQUENCE (0x30)" }

        // H3: Pro P-256 je platna delka SEQUENCE vzdy short-form 6..70 bajtu (zadny long-form 0x81).
        val seqLenByte = derSignature[idx++].toInt() and 0xFF
        require((seqLenByte and 0x80) == 0 && seqLenByte in 6..70) {
            "Nekanonická délka ASN.1 SEQUENCE pro P-256: $seqLenByte"
        }
        require(idx + seqLenByte == derSignature.size) { "Délka ASN.1 SEQUENCE neodpovídá velikosti pole" }

        val (r, nextAfterR) = readDerInteger(derSignature, idx)
        val (sRaw, endIdx) = readDerInteger(derSignature, nextAfterR)
        require(endIdx == derSignature.size) { "Nadbytečná data za (r, s) v DER podpisu" }

        require(r.signum() > 0 && r < P256_ORDER) { "r mimo platný rozsah P-256" }
        require(sRaw.signum() > 0 && sRaw < P256_ORDER) { "s mimo platný rozsah P-256" }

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
        require(start + 2 <= buf.size) { "Neočekávaný konec před ASN.1 INTEGER" }
        require(buf[start].toInt() == 0x02) { "Očekáván tag ASN.1 INTEGER (0x02)" }
        val len = buf[start + 1].toInt() and 0xFF
        require(len in 1..33 && start + 2 + len <= buf.size) {
            "Neplatná délka ASN.1 INTEGER: $len"
        }
        val slice = buf.copyOfRange(start + 2, start + 2 + len)
        // Odmitneme zaporny DER integer (MSB == 1 bez predrazene 0x00)
        require((slice[0].toInt() and 0x80) == 0) { "Záporný ASN.1 INTEGER není povolen" }
        // H3: Vedouci 0x00 bajt je povolen VYHRADNE tehdy, kdyz nasledujici bajt ma nastaveny MSB (0x80).
        if (len > 1 && slice[0].toInt() == 0x00) {
            require((slice[1].toInt() and 0x80) != 0) {
                "Nekanonický padding ASN.1 INTEGER"
            }
        }
        return BigInteger(1, slice) to (start + 2 + len)
    }

    internal fun writeUnsigned32(value: BigInteger, dst: ByteArray, dstOffset: Int) {
        require(value.signum() >= 0) { "Záporná hodnota není povolena" }
        val raw = value.toByteArray()
        val srcOffset = if (raw.size > 32 && raw[0].toInt() == 0) raw.size - 32 else 0
        val copyLen = raw.size - srcOffset
        require(copyLen <= 32) { "Hodnota přesahuje 32 bajtů" }
        val pad = 32 - copyLen
        System.arraycopy(raw, srcOffset, dst, dstOffset + pad, copyLen)
    }
}

/**
 * Hardware Keystore ECDSA P-256 adapter se StrongBox fallbackem a FAIL-CLOSED politikou:
 * - Nejprve zkusi vygenerovat klic v StrongBox (API 28+).
 * - Pri StrongBoxUnavailableException zkusi TEE (Trusted Execution Environment).
 * - Pokud vysledny klic NENI hardwarove chraneny (`isInsideSecureHardware == false`),
 *   FAIL-CLOSED: klic ihned smaze z Keystore a vyhodi SecurityException!
 * - Realmy `apchat` a `apssh` pouzivaji striktne oddeleny stabilni alias `ap.<realm>.device.ecdsa_p256.primary`.
 * - Kanonicke `device_id` odpovida `ithaca-lib` (`src/ap/secure/fingerprint.cpp`):
 *   `SHA-256("ap-device/1\0" || 0x04 || X(32) || Y(32))`.
 */
class AndroidKeystoreAdapter(
    private val realm: String
) {
    init {
        require(realm == "apchat" || realm == "apssh") {
            "Nepodporovaný realm '$realm' (povoleno pouze 'apchat' nebo 'apssh')"
        }
    }

    /** Stabilni per-realm alias podpisoveho hardwaroveho klice zarizeni (ECDSA P-256). */
    fun primaryAlias(): String = "ap.$realm.device.ecdsa_p256.primary"

    /** Oddeleny per-realm alias pro hardwarovou dohodu klice ECDH P-256 (API 31+ PURPOSE_AGREE_KEY). */
    fun agreementAlias(): String = "ap.$realm.device.ecdh_p256.agreement"

    /** Vraci true, pokud zarizeni podporuje hardwarovy `KeyProperties.PURPOSE_AGREE_KEY` (Android 12+ / API 31+). */
    fun supportsHardwareKeyAgreement(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

    fun generateOrLoadHardwareKey(): HardwareKeyResult {
        val alias = primaryAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            val level = generateKeyFailClosed(alias, KeyProperties.PURPOSE_SIGN)
            val cert = ks.getCertificate(alias)
                ?: throw SecurityException("Chybí veřejný klíč pro alias $alias")
            val ecPub = cert.publicKey as? ECPublicKey
                ?: throw SecurityException("Veřejný klíč pro alias $alias není ECPublicKey")
            return HardwareKeyResult(
                alias = alias,
                realm = realm,
                securityLevel = level,
                publicKeySpkiDer = ecPub.encoded,
                deviceId = canonicalDeviceId(ecPub)
            )
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw SecurityException("Alias $alias není PrivateKeyEntry")
        val level = verifyHardwareBackingFailClosed(ks, alias, entry.privateKey)
        val ecPub = entry.certificate.publicKey as? ECPublicKey
            ?: throw SecurityException("Veřejný klíč pro alias $alias není ECPublicKey")
        return HardwareKeyResult(
            alias = alias,
            realm = realm,
            securityLevel = level,
            publicKeySpkiDer = ecPub.encoded,
            deviceId = canonicalDeviceId(ecPub)
        )
    }

    /**
     * Vygeneruje nebo nacte druhy oddeleny HW klic s ucelem `KeyProperties.PURPOSE_AGREE_KEY` (API 31+, ECDH P-256)
     * pod aliasem `ap.<realm>.device.ecdh_p256.agreement` se stejnou fail-closed politikou (StrongBox -> TEE).
     */
    fun generateOrLoadAgreementKey(): HardwareKeyResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw UnsupportedOperationException(
                "Hardwarový PURPOSE_AGREE_KEY (ECDH P-256) vyžaduje Android 12+ (API 31+)."
            )
        }
        val alias = agreementAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            val level = generateKeyFailClosed(alias, KeyProperties.PURPOSE_AGREE_KEY)
            val cert = ks.getCertificate(alias)
                ?: throw SecurityException("Chybí veřejný klíč pro alias $alias")
            val ecPub = cert.publicKey as? ECPublicKey
                ?: throw SecurityException("Veřejný klíč pro alias $alias není ECPublicKey")
            return HardwareKeyResult(
                alias = alias,
                realm = realm,
                securityLevel = level,
                publicKeySpkiDer = ecPub.encoded,
                deviceId = canonicalDeviceId(ecPub)
            )
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw SecurityException("Alias $alias není PrivateKeyEntry")
        val level = verifyHardwareBackingFailClosed(ks, alias, entry.privateKey)
        val ecPub = entry.certificate.publicKey as? ECPublicKey
            ?: throw SecurityException("Veřejný klíč pro alias $alias není ECPublicKey")
        return HardwareKeyResult(
            alias = alias,
            realm = realm,
            securityLevel = level,
            publicKeySpkiDer = ecPub.encoded,
            deviceId = canonicalDeviceId(ecPub)
        )
    }

    /**
     * Bezpecne smaze klic z Android Keystore v ramci daneho realmu (napr. pri wipeDevice nebo rotaci).
     * Zakazuje krizove mazani klice z jineho realmu.
     */
    fun deleteKey(alias: String): Boolean {
        require(alias.startsWith("ap.$realm.")) {
            "Křížové mazání klíče z jiného realmu je zakázáno ($alias vs $realm)"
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
        try {
            deleteKey(primaryAlias())
        } catch (_: Throwable) {
        }
        try {
            deleteKey(agreementAlias())
        } catch (_: Throwable) {
        }
    }

    fun signCanonicalRaw64(alias: String, payload: ByteArray): ByteArray {
        require(alias.startsWith("ap.$realm.")) {
            "Křížové použití klíče z jiného realmu je zakázáno ($alias vs $realm)"
        }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw SecurityException("Klíč $alias nebyl nalezen v Android Keystore")
        verifyHardwareBackingFailClosed(ks, alias, privateKey)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(payload)
        val der = sig.sign()
        return EcDsaDerCodec.derToRaw64(der, normalizeLowS = true)
    }

    private fun generateKeyFailClosed(alias: String, purposes: Int): HardwareSecurityLevel {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generateWithSpec(alias, purposes, useStrongBox = true)
                val key = ks.getKey(alias, null) as PrivateKey
                return verifyHardwareBackingFailClosed(ks, alias, key)
            } catch (_: StrongBoxUnavailableException) {
                // StrongBox neni na zarizeni pritomen -> fallback na TEE s fail-closed overenim
            }
        }

        generateWithSpec(alias, purposes, useStrongBox = false)
        val key = ks.getKey(alias, null) as PrivateKey
        return verifyHardwareBackingFailClosed(ks, alias, key)
    }

    private fun generateWithSpec(alias: String, purposes: Int, useStrongBox: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        if ((purposes and KeyProperties.PURPOSE_SIGN) != 0) {
            builder.setDigests(KeyProperties.DIGEST_SHA256)
        }
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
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

        val level = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.StrongBox
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TrustedEnvironment
                else -> HardwareSecurityLevel.SoftwareRejected
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) {
                HardwareSecurityLevel.TrustedEnvironment
            } else {
                HardwareSecurityLevel.SoftwareRejected
            }
        }

        if (level == HardwareSecurityLevel.SoftwareRejected) {
            try {
                ks.deleteEntry(alias)
            } catch (_: Throwable) {
            }
            throw SecurityException(
                "Fail-closed: zařízení neposkytuje hardwarově chráněný ECDSA P-256 klíč (StrongBox/TEE)."
            )
        }
        return level
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val DEVICE_ID_DOMAIN = "ap-device/1".toByteArray(Charsets.US_ASCII)

        /**
         * Kanonicky vypocet `device_id` presne dle `ithaca-lib/src/ap/secure/fingerprint.cpp`:
         * `SHA-256("ap-device/1\0" || sec1_65B)`, kde `sec1_65B = 0x04 || X(32) || Y(32)`.
         */
        fun canonicalDeviceId(ecPublicKey: ECPublicKey): ByteArray {
            val sec1 = ByteArray(65)
            sec1[0] = 0x04
            EcDsaDerCodec.writeUnsigned32(ecPublicKey.w.affineX, sec1, 1)
            EcDsaDerCodec.writeUnsigned32(ecPublicKey.w.affineY, sec1, 33)

            val md = MessageDigest.getInstance("SHA-256")
            md.update(DEVICE_ID_DOMAIN)
            md.update(0x00)
            md.update(sec1)
            return md.digest()
        }
    }
}

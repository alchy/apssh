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
import java.security.PrivateKey
import java.security.Signature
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
    val publicKeySpkiDer: ByteArray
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

    private fun writeUnsigned32(value: BigInteger, dst: ByteArray, dstOffset: Int) {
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
 * - Realmy `apchat` a `apssh` pouzivaji striktne oddelene prefixy aliasu.
 */
class AndroidKeystoreAdapter(
    private val realm: String
) {
    init {
        require(realm == "apchat" || realm == "apssh") {
            "Nepodporovaný realm '$realm' (povoleno pouze 'apchat' nebo 'apssh')"
        }
    }

    fun aliasFor(deviceLabel: String): String {
        val sanitized = deviceLabel
            .lowercase()
            .replace(Regex("[^a-z0-9._-]"), "_")
            .trim('_')
            .take(32)
            .ifEmpty { "default" }
        return "ap.$realm.device.ecdsa_p256.$sanitized"
    }

    fun generateOrLoadHardwareKey(deviceLabel: String): HardwareKeyResult {
        val alias = aliasFor(deviceLabel)
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            val level = generateKeyFailClosed(alias)
            val cert = ks.getCertificate(alias)
                ?: throw SecurityException("Chybí veřejný klíč pro alias $alias")
            return HardwareKeyResult(alias, realm, level, cert.publicKey.encoded)
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw SecurityException("Alias $alias není PrivateKeyEntry")
        val level = verifyHardwareBackingFailClosed(ks, alias, entry.privateKey)
        return HardwareKeyResult(alias, realm, level, entry.certificate.publicKey.encoded)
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

    private fun generateKeyFailClosed(alias: String): HardwareSecurityLevel {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generateWithSpec(alias, useStrongBox = true)
                val key = ks.getKey(alias, null) as PrivateKey
                return verifyHardwareBackingFailClosed(ks, alias, key)
            } catch (_: StrongBoxUnavailableException) {
                // StrongBox neni na zarizeni pritomen -> fallback na TEE s fail-closed overenim
            }
        }

        generateWithSpec(alias, useStrongBox = false)
        val key = ks.getKey(alias, null) as PrivateKey
        return verifyHardwareBackingFailClosed(ks, alias, key)
    }

    private fun generateWithSpec(alias: String, useStrongBox: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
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
    }
}

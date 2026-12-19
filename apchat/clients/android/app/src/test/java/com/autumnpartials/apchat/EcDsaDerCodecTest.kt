package com.autumnpartials.apchat

import com.autumnpartials.apchat.bridge.EcDsaDerCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.math.BigInteger

class EcDsaDerCodecTest {

    private fun encodeDerSignature(r: BigInteger, s: BigInteger): ByteArray {
        val rBytes = r.toByteArray()
        val sBytes = s.toByteArray()
        val body = ByteArrayOutputStream().apply {
            write(0x02)
            write(rBytes.size)
            write(rBytes)
            write(0x02)
            write(sBytes.size)
            write(sBytes)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x30)
            write(body.size)
            write(body)
        }.toByteArray()
    }

    @Test
    fun derToRaw64StripsLeadingZeroAndPadsShortIntegers() {
        // r ma MSB == 1 (33 B v DER s vedouci 0x00), s je kratke (2 bajty -> doplni se zleva 30 nulami)
        val r = BigInteger("800102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 16)
        val s = BigInteger("0123", 16)
        val der = encodeDerSignature(r, s)

        val raw64 = EcDsaDerCodec.derToRaw64(der, normalizeLowS = true)
        assertEquals(64, raw64.size)

        val parsedR = BigInteger(1, raw64.copyOfRange(0, 32))
        val parsedS = BigInteger(1, raw64.copyOfRange(32, 64))
        assertEquals(r, parsedR)
        assertEquals(s, parsedS)
    }

    @Test
    fun derToRaw64NormalizesHighSToLowS() {
        val r = BigInteger("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16)
        val highS = EcDsaDerCodec.P256_ORDER.subtract(BigInteger.valueOf(42))
        assertTrue(highS > EcDsaDerCodec.P256_HALF_ORDER)

        val der = encodeDerSignature(r, highS)
        val raw64 = EcDsaDerCodec.derToRaw64(der, normalizeLowS = true)
        val normalizedS = BigInteger(1, raw64.copyOfRange(32, 64))

        assertEquals(BigInteger.valueOf(42), normalizedS)
        assertTrue(normalizedS <= EcDsaDerCodec.P256_HALF_ORDER)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsMalformedSequence() {
        EcDsaDerCodec.derToRaw64(byteArrayOf(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01))
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsZeroR() {
        val der = encodeDerSignature(BigInteger.ZERO, BigInteger.ONE)
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsZeroS() {
        val der = encodeDerSignature(BigInteger.ONE, BigInteger.ZERO)
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsRGreaterOrEqualOrder() {
        val der = encodeDerSignature(EcDsaDerCodec.P256_ORDER, BigInteger.ONE)
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsSGreaterOrEqualOrder() {
        val der = encodeDerSignature(BigInteger.ONE, EcDsaDerCodec.P256_ORDER)
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsNonCanonicalLeadingZeroBefore0x7F() {
        // INTEGER r = [0x00, 0x7F] (nekanonicky padding), s = [0x01]
        val der = byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x7F, 0x02, 0x01, 0x01)
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsNonCanonicalDoubleLeadingZero() {
        // INTEGER r = [0x00, 0x00, 0x01], s = [0x01]
        val der = byteArrayOf(0x30, 0x08, 0x02, 0x03, 0x00, 0x00, 0x01, 0x02, 0x01, 0x01)
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test(expected = IllegalArgumentException::class)
    fun derToRaw64RejectsLongFormSequenceLength0x81_0x46() {
        // Long-form delka 0x81 0x46 (70 bajtu) je pro DER P-256 nekanonicka
        val body = ByteArray(70)
        body[0] = 0x02
        body[1] = 0x20
        body[33] = 0x01
        body[34] = 0x02
        body[35] = 0x20
        body[67] = 0x01
        val der = byteArrayOf(0x30, 0x81.toByte(), 0x46) + body
        EcDsaDerCodec.derToRaw64(der)
    }

    @Test
    fun exactBytesPreservedForCanonicalValues() {
        val rBytes = ByteArray(32) { (it + 1).toByte() }
        val sBytes = ByteArray(32) { (0x40 - it).toByte() }
        val der = encodeDerSignature(BigInteger(1, rBytes), BigInteger(1, sBytes))
        val raw64 = EcDsaDerCodec.derToRaw64(der, normalizeLowS = true)

        assertArrayEquals(rBytes, raw64.copyOfRange(0, 32))
        assertArrayEquals(sBytes, raw64.copyOfRange(32, 64))
    }
}

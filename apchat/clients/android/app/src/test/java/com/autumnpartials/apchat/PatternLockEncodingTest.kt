package com.autumnpartials.apchat

import com.autumnpartials.apchat.ui.encodePatternCredential
import com.autumnpartials.apchat.ui.intermediatePatternNode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PatternLockEncodingTest {

    @Test
    fun encodesValidSixDotPatternAsAsciiDigits() {
        val bytes = encodePatternCredential(listOf(0, 1, 4, 7, 8, 5))
        assertNotNull(bytes)
        assertArrayEquals("9014785".toByteArray(Charsets.US_ASCII), bytes)
        assertEquals(7, bytes!!.size)
        assertTrue(bytes.all { it in '0'.code.toByte()..'9'.code.toByte() })
    }

    @Test
    fun encodesFullNineDotPatternAsAsciiDigits() {
        val bytes = encodePatternCredential(listOf(0, 1, 2, 5, 8, 7, 6, 3, 4))
        assertNotNull(bytes)
        assertArrayEquals("9012587634".toByteArray(Charsets.US_ASCII), bytes)
        assertEquals(10, bytes!!.size)
        assertTrue(bytes.all { it in '0'.code.toByte()..'9'.code.toByte() })
    }

    @Test
    fun rejectsTooShortPattern() {
        assertNull(encodePatternCredential(listOf(0, 1, 2, 3, 4)))
    }

    @Test
    fun rejectsOutOfRangeNode() {
        assertNull(encodePatternCredential(listOf(0, 1, 2, 3, 4, 9)))
        assertNull(encodePatternCredential(listOf(-1, 0, 1, 2, 3, 4)))
    }

    @Test
    fun rejectsDuplicateNodes() {
        assertNull(encodePatternCredential(listOf(0, 1, 4, 7, 8, 4)))
    }

    @Test
    fun intermediatePatternNodeDetectsSkippedMidpoints() {
        // Horizontalni
        assertEquals(1, intermediatePatternNode(0, 2))
        assertEquals(1, intermediatePatternNode(2, 0))
        assertEquals(4, intermediatePatternNode(3, 5))
        assertEquals(7, intermediatePatternNode(6, 8))
        // Vertikalni
        assertEquals(3, intermediatePatternNode(0, 6))
        assertEquals(4, intermediatePatternNode(1, 7))
        assertEquals(5, intermediatePatternNode(2, 8))
        // Diagonalni
        assertEquals(4, intermediatePatternNode(0, 8))
        assertEquals(4, intermediatePatternNode(8, 0))
        assertEquals(4, intermediatePatternNode(2, 6))
        assertEquals(4, intermediatePatternNode(6, 2))
        // Zadne preskocene mezibody
        assertNull(intermediatePatternNode(0, 1))
        assertNull(intermediatePatternNode(0, 5))
        assertNull(intermediatePatternNode(1, 6))
        assertNull(intermediatePatternNode(4, 4))
        assertNull(intermediatePatternNode(-1, 2))
        assertNull(intermediatePatternNode(0, 9))
    }
}

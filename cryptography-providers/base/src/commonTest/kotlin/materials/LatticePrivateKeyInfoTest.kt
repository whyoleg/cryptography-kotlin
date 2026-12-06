/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.base.materials

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import kotlinx.serialization.*
import kotlin.test.*

@OptIn(CryptographyProviderApi::class)
class LatticePrivateKeyInfoTest {
    private val seed = ByteArray(32) { it.toByte() }
    private val expandedKey = ByteArray(4032) { (it * 7).toByte() }

    @Test
    fun testSeedRoundtrip() {
        val encoded = encodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA65, seed, expandedKey)
        val decoded = decodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA65, encoded)
        assertContentEquals(seed, decoded.seed)
        assertNull(decoded.expandedKey)
    }

    @Test
    fun testExpandedKeyRoundtrip() {
        val encoded = encodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA65, null, expandedKey)
        val decoded = decodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA65, encoded)
        assertNull(decoded.seed)
        assertContentEquals(expandedKey, decoded.expandedKey)
    }

    // ML-DSA-44 private key in `seed` format: SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING { [0] seed } }
    @Test
    fun testSeedEncodingMatchesRfc() {
        val rfcSeed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToByteArray()
        val expected = "3034020100300b0609608648016503040311042280200001" +
                "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        assertEquals(
            expected,
            encodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA44, rfcSeed, null).toHexString()
        )
    }

    @Test
    fun testBothDecoding() {
        // both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
        val both = byteArrayOf(0x30, 0x82.toByte(), 0x0F, 0xE6.toByte()) +
                byteArrayOf(0x04, 0x20) + seed +
                byteArrayOf(0x04, 0x82.toByte(), 0x0F, 0xC0.toByte()) + expandedKey
        val encoded = wrapPrivateKeyInfo(0, PqcAlgorithmIdentifier(ObjectIdentifier.MLDSA65), both)
        val decoded = decodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA65, encoded)
        assertContentEquals(seed, decoded.seed)
        assertContentEquals(expandedKey, decoded.expandedKey)
    }

    @Test
    fun testWrongAlgorithmFails() {
        val encoded = encodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA65, seed, null)
        assertFails { decodeLatticePrivateKeyInfo(ObjectIdentifier.MLDSA87, encoded) }
    }

    @Test
    fun testAlgorithmIdentifierEncoding() {
        // RFC 9881: parameters field is absent
        assertEquals(
            "300b0609608648016503040312",
            Der.encodeToByteArray<AlgorithmIdentifier>(PqcAlgorithmIdentifier(ObjectIdentifier.MLDSA65)).toHexString()
        )
        assertEquals(
            PqcAlgorithmIdentifier(ObjectIdentifier.MLKEM768),
            Der.decodeFromByteArray<AlgorithmIdentifier>("300b0609608648016503040402".hexToByteArray())
        )
    }
}

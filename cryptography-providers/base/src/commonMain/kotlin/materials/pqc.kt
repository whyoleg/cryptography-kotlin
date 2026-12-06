/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.base.materials

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*

/**
 * Private key representation of lattice-based algorithms (ML-KEM, ML-DSA) inside PKCS#8 `PrivateKeyInfo`
 * as defined in [RFC 9935](https://datatracker.ietf.org/doc/html/rfc9935) and [RFC 9881](https://datatracker.ietf.org/doc/html/rfc9881):
 * ```
 * PrivateKey ::= CHOICE {
 *   seed [0] IMPLICIT OCTET STRING,
 *   expandedKey OCTET STRING,
 *   both SEQUENCE {
 *     seed OCTET STRING,
 *     expandedKey OCTET STRING
 *   }
 * }
 * ```
 * At least one of [seed] or [expandedKey] is not null.
 */
@CryptographyProviderApi
public class LatticePrivateKey(
    public val seed: ByteArray?,
    public val expandedKey: ByteArray?,
) {
    init {
        require(seed != null || expandedKey != null) { "Either seed or expandedKey should be present" }
    }
}

/**
 * Decodes PKCS#8 `PrivateKeyInfo` of lattice-based algorithm, supporting all private key representations.
 */
@CryptographyProviderApi
public fun decodeLatticePrivateKeyInfo(algorithm: ObjectIdentifier, input: ByteArray): LatticePrivateKey {
    val privateKey = unwrapPrivateKeyInfo(algorithm, input)
    val (tag, start, end) = readDerTlv(privateKey, 0)
    check(end == privateKey.size) { "Unexpected trailing data in private key" }
    return when (tag) {
        SEED_TAG          -> LatticePrivateKey(seed = privateKey.copyOfRange(start, end), expandedKey = null)
        OCTET_STRING_TAG  -> LatticePrivateKey(seed = null, expandedKey = privateKey.copyOfRange(start, end))
        SEQUENCE_TAG      -> {
            val seed = readDerTlv(privateKey, start)
            check(seed.tag == OCTET_STRING_TAG) { "Expected OCTET STRING for seed, received tag: ${seed.tag}" }
            val expandedKey = readDerTlv(privateKey, seed.end)
            check(expandedKey.tag == OCTET_STRING_TAG) { "Expected OCTET STRING for expandedKey, received tag: ${expandedKey.tag}" }
            check(expandedKey.end == end) { "Unexpected trailing data in private key" }
            LatticePrivateKey(
                seed = privateKey.copyOfRange(seed.start, seed.end),
                expandedKey = privateKey.copyOfRange(expandedKey.start, expandedKey.end)
            )
        }
        else              -> error("Unexpected private key representation, tag: $tag")
    }
}

/**
 * Encodes PKCS#8 `PrivateKeyInfo` of lattice-based algorithm.
 * If [seed] is available, the `seed` representation is used, otherwise the `expandedKey` representation is used.
 */
@CryptographyProviderApi
public fun encodeLatticePrivateKeyInfo(algorithm: ObjectIdentifier, seed: ByteArray?, expandedKey: ByteArray?): ByteArray {
    val privateKey = when {
        seed != null        -> encodeDerTlv(SEED_TAG, seed)
        expandedKey != null -> encodeDerTlv(OCTET_STRING_TAG, expandedKey)
        else                -> error("Either seed or expandedKey should be present")
    }
    return wrapPrivateKeyInfo(0, PqcAlgorithmIdentifier(algorithm), privateKey)
}

private const val SEED_TAG: Int = 0x80 // [0] IMPLICIT primitive
private const val OCTET_STRING_TAG: Int = 0x04
private const val SEQUENCE_TAG: Int = 0x30

private class DerTlv(val tag: Int, val start: Int, val end: Int) {
    operator fun component1(): Int = tag
    operator fun component2(): Int = start
    operator fun component3(): Int = end
}

private fun readDerTlv(input: ByteArray, offset: Int): DerTlv {
    check(offset + 2 <= input.size) { "Unexpected end of DER input" }
    val tag = input[offset].toInt() and 0xFF
    val firstLengthByte = input[offset + 1].toInt() and 0xFF
    var start = offset + 2
    val length = when {
        firstLengthByte < 0x80  -> firstLengthByte
        firstLengthByte == 0x80 -> error("Indefinite length is not supported in DER")
        else                    -> {
            val lengthBytes = firstLengthByte and 0x7F
            check(lengthBytes <= 3) { "DER length is too big" }
            check(start + lengthBytes <= input.size) { "Unexpected end of DER input" }
            var length = 0
            repeat(lengthBytes) { length = (length shl 8) or (input[start + it].toInt() and 0xFF) }
            start += lengthBytes
            length
        }
    }
    check(start + length <= input.size) { "Unexpected end of DER input" }
    return DerTlv(tag, start, start + length)
}

private fun encodeDerTlv(tag: Int, content: ByteArray): ByteArray {
    val length = content.size
    val lengthBytes = when {
        length < 0x80    -> byteArrayOf(length.toByte())
        length < 0x100   -> byteArrayOf(0x81.toByte(), length.toByte())
        length < 0x10000 -> byteArrayOf(0x82.toByte(), (length shr 8).toByte(), length.toByte())
        else             -> byteArrayOf(0x83.toByte(), (length shr 16).toByte(), (length shr 8).toByte(), length.toByte())
    }
    return byteArrayOf(tag.toByte()) + lengthBytes + content
}

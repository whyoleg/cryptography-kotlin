/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.base.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*

/**
 * Validates context string for ML-DSA and SLH-DSA signatures (FIPS 204/205): it should be at most 255 bytes.
 */
@CryptographyProviderApi
public fun validateSignatureContext(context: ByteArray) {
    require(context.size <= 255) { "context must be at most 255 bytes, but was ${context.size}" }
}

/**
 * Returns DER encoded OID of the pre-hash [digest] for HashML-DSA and HashSLH-DSA (FIPS 204/205),
 * or `null` if the digest is not approved for pre-hashing.
 */
@CryptographyProviderApi
public fun preHashDigestOid(digest: CryptographyAlgorithmId<Digest>): ByteArray? {
    // 2.16.840.1.101.3.4.2.X
    val lastArc = when (digest) {
        SHA256   -> 0x01
        SHA384   -> 0x02
        SHA512   -> 0x03
        SHA224   -> 0x04
        SHA3_224 -> 0x07
        SHA3_256 -> 0x08
        SHA3_384 -> 0x09
        SHA3_512 -> 0x0A
        else     -> return null
    }
    return byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, lastArc.toByte())
}

/**
 * Returns the prefix of the message `M'` used in pre-hash variants (HashML-DSA and HashSLH-DSA)
 * as defined in FIPS 204 Algorithm 4 and FIPS 205 Algorithm 23:
 * `M' = 1 || len(ctx) || ctx || OID(PH) || PH(M)`
 */
@CryptographyProviderApi
public fun preHashMessagePrefix(context: ByteArray, digest: CryptographyAlgorithmId<Digest>): ByteArray {
    validateSignatureContext(context)
    val oid = preHashDigestOid(digest) ?: throw IllegalArgumentException("Digest ${digest.name} is not supported for pre-hashing")
    return byteArrayOf(1, context.size.toByte()) + context + oid
}

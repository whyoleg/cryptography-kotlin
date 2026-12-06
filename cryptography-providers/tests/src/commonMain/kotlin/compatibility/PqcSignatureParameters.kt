/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.compatibility

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import dev.whyoleg.cryptography.providers.tests.compatibility.api.*
import dev.whyoleg.cryptography.random.*
import kotlinx.io.bytestring.*
import kotlinx.serialization.*

// signing options of ML-DSA and SLH-DSA
@Serializable
internal data class PqcSignatureParameters(
    val context: SerializableByteString,
    val preHashDigestName: String?,
    val deterministic: Boolean,
) : TestParameters {
    val preHashDigest: CryptographyAlgorithmId<Digest>? get() = preHashDigestName?.let(::digest)

    fun isSupported(scope: AlgorithmTestScope<*>): Boolean {
        val digest = preHashDigest
        return (context.isEmpty() || scope.supportsSignatureContext()) &&
                (digest == null || scope.supportsPreHashDigest(digest)) &&
                (!deterministic || scope.supportsDeterministicSignature())
    }

    companion object {
        fun generate(scope: AlgorithmTestScope<*>): List<PqcSignatureParameters> = listOf(
            PqcSignatureParameters(ByteString(), null, false),
            PqcSignatureParameters(ByteString(CryptographyRandom.nextBytes(16)), null, false),
            PqcSignatureParameters(ByteString(), null, true),
            PqcSignatureParameters(ByteString(CryptographyRandom.nextBytes(32)), null, true),
            PqcSignatureParameters(ByteString(), SHA256.name, false),
            PqcSignatureParameters(ByteString(CryptographyRandom.nextBytes(8)), SHA512.name, true),
            PqcSignatureParameters(ByteString(), SHA3_256.name, true),
        ).filter { it.isSupported(scope) }
    }
}

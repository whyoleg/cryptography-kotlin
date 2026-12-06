/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.default

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.tests.*
import dev.whyoleg.cryptography.random.*
import kotlinx.io.bytestring.*
import kotlin.test.*

// common checks for ML-DSA and SLH-DSA signatures with different options
interface PqcSignatureTest : SignatureTest {

    class Signer(
        val generator: (context: ByteArray, preHashDigest: CryptographyAlgorithmId<Digest>?, deterministic: Boolean) -> SignatureGenerator,
        val verifier: (context: ByteArray, preHashDigest: CryptographyAlgorithmId<Digest>?) -> SignatureVerifier,
    )

    suspend fun AlgorithmTestScope<*>.assertSignatureOptions(
        signer: Signer,
        signatureSize: Int,
        dataSizes: List<Int>,
        preHashDigests: List<CryptographyAlgorithmId<Digest>>,
    ) {
        val emptyContext = ByteArray(0)
        val contexts = buildList {
            add(emptyContext)
            if (supportsSignatureContext()) {
                add(CryptographyRandom.nextBytes(1))
                add(CryptographyRandom.nextBytes(255))
            }
        }

        val digests: List<CryptographyAlgorithmId<Digest>?> = listOf(null) + preHashDigests.filter(::supportsPreHashDigest)

        digests.forEach { digest ->
            contexts.forEach { context ->
                logger.log { "digest = ${digest?.name}, context.size = ${context.size}" }
                val generator = signer.generator(context, digest, false)
                val verifier = signer.verifier(context, digest)

                dataSizes.forEach { dataSize ->
                    if (!supportsDataInput(dataSize)) return@forEach
                    val data = CryptographyRandom.nextBytes(dataSize)
                    val signature = generator.generateSignature(data)
                    assertEquals(signatureSize, signature.size)
                    verifier.assertVerifySignature(data, signature)

                    // different data
                    assertFalse(verifier.tryVerifySignature(data + byteArrayOf(1), signature))
                }

                val data = CryptographyRandom.nextBytes(100)
                val signature = generator.generateSignature(data)
                // different context
                if (supportsSignatureContext()) {
                    val otherContext = when {
                        context.isEmpty() -> byteArrayOf(0)
                        else              -> context.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                    }
                    assertFalse(signer.verifier(otherContext, digest).tryVerifySignature(data, signature))
                }
                // pre-hash and pure signatures are not interchangeable
                if (digest != null) {
                    assertFalse(signer.verifier(context, null).tryVerifySignature(data, signature))
                }
                // corrupted signature
                val corrupted = signature.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
                assertFalse(verifier.tryVerifySignature(data, corrupted))
                assertFalse(verifier.tryVerifySignature(data, signature.copyOf(signature.size - 1)))
                assertFails { verifier.verifySignature(data, corrupted) }

                // deterministic and hedged signing
                if (supportsDeterministicSignature()) {
                    val deterministic = signer.generator(context, digest, true)
                    val signature1 = deterministic.generateSignature(data)
                    val signature2 = deterministic.generateSignature(data)
                    assertContentEquals(signature1, signature2)
                    verifier.assertVerifySignature(data, signature1)
                }
                val hedged1 = generator.generateSignature(data)
                val hedged2 = generator.generateSignature(data)
                assertFalse(hedged1.contentEquals(hedged2), "hedged signatures should be randomized")
            }
        }

        // not approved digest
        assertFails { signer.generator(emptyContext, SHA1, false).generateSignature(ByteArray(1)) }

        // context is limited to 255 bytes
        assertFails { signer.generator(ByteArray(256), null, false).generateSignature(ByteArray(1)) }
        assertFails { signer.verifier(ByteArray(256), null).verifySignature(ByteArray(1), ByteArray(signatureSize)) }
    }

    suspend fun AlgorithmTestScope<*>.assertSignatureFunctions(
        signer: Signer,
        preHashDigests: List<CryptographyAlgorithmId<Digest>>,
    ) {
        if (!supportsFunctions()) return

        val digests: List<CryptographyAlgorithmId<Digest>?> = listOf(null) + preHashDigests.filter(::supportsPreHashDigest)
        digests.forEach { digest ->
            logger.log { "digest = ${digest?.name}" }
            val data = ByteString(CryptographyRandom.nextBytes(CryptographyRandom.nextInt(1024, 20000)))
            assertSignaturesViaFunction(
                signatureGenerator = signer.generator(ByteArray(0), digest, false),
                signatureVerifier = signer.verifier(ByteArray(0), digest),
                data = data
            )
        }
    }
}

// DER sizes of keys with `AlgorithmIdentifier` without parameters (OID with 9 bytes)
private fun derSize(contentSize: Int): Int = 1 + contentSize + when {
    contentSize < 0x80  -> 1
    contentSize < 0x100 -> 2
    else                -> 3
}

private const val ALGORITHM_IDENTIFIER_SIZE = 13

fun derSubjectPublicKeyInfoSize(keySize: Int): Int =
    derSize(ALGORITHM_IDENTIFIER_SIZE + derSize(keySize + 1))

fun derPrivateKeyInfoSize(keySize: Int): Int =
    derSize(3 + ALGORITHM_IDENTIFIER_SIZE + derSize(keySize))

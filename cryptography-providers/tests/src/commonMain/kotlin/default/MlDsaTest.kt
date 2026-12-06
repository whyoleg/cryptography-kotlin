/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.default

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import kotlin.test.*

abstract class MlDsaTest(provider: CryptographyProvider) : AlgorithmTest<MLDSA>(MLDSA, provider), PqcSignatureTest {

    private class MlDsaSize(
        val parameterSet: MLDSA.ParameterSet,
        val publicKeySize: Int,
        val expandedPrivateKeySize: Int,
        val signatureSize: Int,
    )

    private val sizes = listOf(
        MlDsaSize(MLDSA.ParameterSet.MLDSA44, publicKeySize = 1312, expandedPrivateKeySize = 2560, signatureSize = 2420),
        MlDsaSize(MLDSA.ParameterSet.MLDSA65, publicKeySize = 1952, expandedPrivateKeySize = 4032, signatureSize = 3309),
        MlDsaSize(MLDSA.ParameterSet.MLDSA87, publicKeySize = 2592, expandedPrivateKeySize = 4896, signatureSize = 4627),
    )

    private val MLDSA.KeyPair.signer
        get() = PqcSignatureTest.Signer(
            generator = privateKey::signatureGenerator,
            verifier = publicKey::signatureVerifier,
        )

    @Test
    fun testSizes() = testWithAlgorithm {
        sizes.forEach { size ->
            if (!supportsParameterSet(size.parameterSet)) return@forEach
            logger.log { "parameterSet = ${size.parameterSet}" }

            val keyPair = algorithm.keyPairGenerator(size.parameterSet).generateKey()

            assertEquals(size.publicKeySize, keyPair.publicKey.encodeToByteArray(MLDSA.PublicKey.Format.RAW).size)
            if (supportsFormat(MLDSA.PublicKey.Format.DER)) {
                assertEquals(derSubjectPublicKeyInfoSize(size.publicKeySize), keyPair.publicKey.encodeToByteArray(MLDSA.PublicKey.Format.DER).size)
            }
            assertEquals(32, keyPair.privateKey.encodeToByteArray(MLDSA.PrivateKey.Format.RAW).size)
            if (supportsFormat(MLDSA.PrivateKey.Format.RAW.Expanded) && supportsExpandedPrivateKeyFromSeed()) {
                assertEquals(size.expandedPrivateKeySize, keyPair.privateKey.encodeToByteArray(MLDSA.PrivateKey.Format.RAW.Expanded).size)
            }

            val data = ByteArray(100)
            val signature = keyPair.privateKey.signatureGenerator().generateSignature(data)
            assertEquals(size.signatureSize, signature.size)
            keyPair.publicKey.signatureVerifier().assertVerifySignature(data, signature)
        }
    }

    @Test
    fun testSignatureOptions() = testWithAlgorithm {
        sizes.forEach { size ->
            if (!supportsParameterSet(size.parameterSet)) return@forEach
            logger.log { "parameterSet = ${size.parameterSet}" }

            val keyPair = algorithm.keyPairGenerator(size.parameterSet).generateKey()
            assertSignatureOptions(
                signer = keyPair.signer,
                signatureSize = size.signatureSize,
                dataSizes = listOf(0, 1, 1000, 100000),
                preHashDigests = PreHashDigests,
            )
        }
    }

    @Test
    fun testFunctions() = testWithAlgorithm {
        MLDSA.ParameterSet.entries.forEach { parameterSet ->
            if (!supportsParameterSet(parameterSet)) return@forEach
            logger.log { "parameterSet = $parameterSet" }

            val keyPair = algorithm.keyPairGenerator(parameterSet).generateKey()
            assertSignatureFunctions(keyPair.signer, preHashDigests = listOf(SHA256, SHA3_512))
        }
    }

    @Test
    fun testKeyEncoding() = testWithAlgorithm {
        MLDSA.ParameterSet.entries.forEach { parameterSet ->
            if (!supportsParameterSet(parameterSet)) return@forEach
            logger.log { "parameterSet = $parameterSet" }

            val keyPair = algorithm.keyPairGenerator(parameterSet).generateKey()
            val publicKeyDecoder = algorithm.publicKeyDecoder(parameterSet)
            val privateKeyDecoder = algorithm.privateKeyDecoder(parameterSet)
            val rawPublicKey = keyPair.publicKey.encodeToByteString(MLDSA.PublicKey.Format.RAW)
            val seed = keyPair.privateKey.encodeToByteString(MLDSA.PrivateKey.Format.RAW)
            val data = ByteArray(100)

            assertContentEquals(rawPublicKey, keyPair.privateKey.getPublicKey().encodeToByteString(MLDSA.PublicKey.Format.RAW))

            val signature = keyPair.privateKey.signatureGenerator().generateSignature(data)

            listOf(
                MLDSA.PublicKey.Format.RAW,
                MLDSA.PublicKey.Format.DER,
                MLDSA.PublicKey.Format.PEM,
            ).forEach { format ->
                if (!supportsFormat(format)) return@forEach
                val decoded = publicKeyDecoder.decodeFromByteString(format, keyPair.publicKey.encodeToByteString(format))
                assertContentEquals(rawPublicKey, decoded.encodeToByteString(MLDSA.PublicKey.Format.RAW), "public key $format")
                decoded.signatureVerifier().assertVerifySignature(data, signature)
            }

            listOf(
                MLDSA.PrivateKey.Format.RAW,
                MLDSA.PrivateKey.Format.RAW.Expanded,
                MLDSA.PrivateKey.Format.DER,
                MLDSA.PrivateKey.Format.PEM,
            ).forEach { format ->
                if (!supportsFormat(format)) return@forEach
                if (format == MLDSA.PrivateKey.Format.RAW.Expanded && !supportsExpandedPrivateKeyFromSeed()) return@forEach
                val decoded = privateKeyDecoder.decodeFromByteString(format, keyPair.privateKey.encodeToByteString(format))
                assertContentEquals(
                    rawPublicKey,
                    decoded.getPublicKey().encodeToByteString(MLDSA.PublicKey.Format.RAW),
                    "public key from private key $format"
                )
                if (format != MLDSA.PrivateKey.Format.RAW.Expanded) {
                    assertContentEquals(seed, decoded.encodeToByteString(MLDSA.PrivateKey.Format.RAW), "private key seed $format")
                }
                keyPair.publicKey.signatureVerifier().assertVerifySignature(data, decoded.signatureGenerator().generateSignature(data))
            }

            // wrong sizes
            assertFails { publicKeyDecoder.decodeFromByteString(MLDSA.PublicKey.Format.RAW, rawPublicKey.substring(1)) }
            assertFails { privateKeyDecoder.decodeFromByteString(MLDSA.PrivateKey.Format.RAW, seed.substring(1)) }
        }
    }
}

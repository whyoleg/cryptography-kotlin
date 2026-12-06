/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.default

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import kotlin.test.*

abstract class SlhDsaTest(provider: CryptographyProvider) : AlgorithmTest<SLHDSA>(SLHDSA, provider), PqcSignatureTest {

    private class SlhDsaSize(
        val parameterSet: SLHDSA.ParameterSet,
        val n: Int,
        val signatureSize: Int,
    )

    private val sizes = listOf(
        SlhDsaSize(SLHDSA.ParameterSet.SHA2_128s, n = 16, signatureSize = 7856),
        SlhDsaSize(SLHDSA.ParameterSet.SHA2_128f, n = 16, signatureSize = 17088),
        SlhDsaSize(SLHDSA.ParameterSet.SHA2_192s, n = 24, signatureSize = 16224),
        SlhDsaSize(SLHDSA.ParameterSet.SHA2_192f, n = 24, signatureSize = 35664),
        SlhDsaSize(SLHDSA.ParameterSet.SHA2_256s, n = 32, signatureSize = 29792),
        SlhDsaSize(SLHDSA.ParameterSet.SHA2_256f, n = 32, signatureSize = 49856),
        SlhDsaSize(SLHDSA.ParameterSet.SHAKE_128s, n = 16, signatureSize = 7856),
        SlhDsaSize(SLHDSA.ParameterSet.SHAKE_128f, n = 16, signatureSize = 17088),
        SlhDsaSize(SLHDSA.ParameterSet.SHAKE_192s, n = 24, signatureSize = 16224),
        SlhDsaSize(SLHDSA.ParameterSet.SHAKE_192f, n = 24, signatureSize = 35664),
        SlhDsaSize(SLHDSA.ParameterSet.SHAKE_256s, n = 32, signatureSize = 29792),
        SlhDsaSize(SLHDSA.ParameterSet.SHAKE_256f, n = 32, signatureSize = 49856),
    )

    // `s` parameter sets are slow, so most of the tests use only fast ones
    private val fastSizes = sizes.filter { it.parameterSet.name.endsWith("128f") }

    private val SLHDSA.KeyPair.signer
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

            assertEquals(2 * size.n, keyPair.publicKey.encodeToByteArray(SLHDSA.PublicKey.Format.RAW).size)
            if (supportsFormat(SLHDSA.PublicKey.Format.DER)) {
                assertEquals(derSubjectPublicKeyInfoSize(2 * size.n), keyPair.publicKey.encodeToByteArray(SLHDSA.PublicKey.Format.DER).size)
            }
            assertEquals(4 * size.n, keyPair.privateKey.encodeToByteArray(SLHDSA.PrivateKey.Format.RAW).size)
            if (supportsFormat(SLHDSA.PrivateKey.Format.DER)) {
                assertEquals(derPrivateKeyInfoSize(4 * size.n), keyPair.privateKey.encodeToByteArray(SLHDSA.PrivateKey.Format.DER).size)
            }

            val data = ByteArray(100)
            val signature = keyPair.privateKey.signatureGenerator().generateSignature(data)
            assertEquals(size.signatureSize, signature.size)
            keyPair.publicKey.signatureVerifier().assertVerifySignature(data, signature)
        }
    }

    @Test
    fun testSignatureOptions() = testWithAlgorithm {
        fastSizes.forEach { size ->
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
        fastSizes.forEach { size ->
            if (!supportsParameterSet(size.parameterSet)) return@forEach
            logger.log { "parameterSet = ${size.parameterSet}" }

            val keyPair = algorithm.keyPairGenerator(size.parameterSet).generateKey()
            assertSignatureFunctions(keyPair.signer, preHashDigests = listOf(SHA256, SHA3_512))
        }
    }

    @Test
    fun testKeyEncoding() = testWithAlgorithm {
        fastSizes.forEach { size ->
            val parameterSet = size.parameterSet
            if (!supportsParameterSet(parameterSet)) return@forEach
            logger.log { "parameterSet = $parameterSet" }

            val keyPair = algorithm.keyPairGenerator(parameterSet).generateKey()
            val publicKeyDecoder = algorithm.publicKeyDecoder(parameterSet)
            val privateKeyDecoder = algorithm.privateKeyDecoder(parameterSet)
            val rawPublicKey = keyPair.publicKey.encodeToByteString(SLHDSA.PublicKey.Format.RAW)
            val rawPrivateKey = keyPair.privateKey.encodeToByteString(SLHDSA.PrivateKey.Format.RAW)
            val data = ByteArray(100)

            assertContentEquals(rawPublicKey, keyPair.privateKey.getPublicKey().encodeToByteString(SLHDSA.PublicKey.Format.RAW))

            val signature = keyPair.privateKey.signatureGenerator().generateSignature(data)

            listOf(
                SLHDSA.PublicKey.Format.RAW,
                SLHDSA.PublicKey.Format.DER,
                SLHDSA.PublicKey.Format.PEM,
            ).forEach { format ->
                if (!supportsFormat(format)) return@forEach
                val decoded = publicKeyDecoder.decodeFromByteString(format, keyPair.publicKey.encodeToByteString(format))
                assertContentEquals(rawPublicKey, decoded.encodeToByteString(SLHDSA.PublicKey.Format.RAW), "public key $format")
                decoded.signatureVerifier().assertVerifySignature(data, signature)
            }

            listOf(
                SLHDSA.PrivateKey.Format.RAW,
                SLHDSA.PrivateKey.Format.DER,
                SLHDSA.PrivateKey.Format.PEM,
            ).forEach { format ->
                if (!supportsFormat(format)) return@forEach
                val decoded = privateKeyDecoder.decodeFromByteString(format, keyPair.privateKey.encodeToByteString(format))
                assertContentEquals(rawPrivateKey, decoded.encodeToByteString(SLHDSA.PrivateKey.Format.RAW), "private key $format")
                assertContentEquals(
                    rawPublicKey,
                    decoded.getPublicKey().encodeToByteString(SLHDSA.PublicKey.Format.RAW),
                    "public key from private key $format"
                )
            }

            // wrong sizes
            assertFails { publicKeyDecoder.decodeFromByteString(SLHDSA.PublicKey.Format.RAW, rawPublicKey.substring(1)) }
            assertFails { privateKeyDecoder.decodeFromByteString(SLHDSA.PrivateKey.Format.RAW, rawPrivateKey.substring(1)) }
        }
    }
}

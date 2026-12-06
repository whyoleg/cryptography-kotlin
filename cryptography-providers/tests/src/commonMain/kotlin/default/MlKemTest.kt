/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.default

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import kotlin.test.*

abstract class MlKemTest(provider: CryptographyProvider) : AlgorithmTest<MLKEM>(MLKEM, provider) {

    private class MlKemSize(
        val parameterSet: MLKEM.ParameterSet,
        val publicKeySize: Int,
        val expandedPrivateKeySize: Int,
        val ciphertextSize: Int,
    )

    private val sizes = listOf(
        MlKemSize(MLKEM.ParameterSet.MLKEM512, publicKeySize = 800, expandedPrivateKeySize = 1632, ciphertextSize = 768),
        MlKemSize(MLKEM.ParameterSet.MLKEM768, publicKeySize = 1184, expandedPrivateKeySize = 2400, ciphertextSize = 1088),
        MlKemSize(MLKEM.ParameterSet.MLKEM1024, publicKeySize = 1568, expandedPrivateKeySize = 3168, ciphertextSize = 1568),
    )

    @Test
    fun testSizes() = testWithAlgorithm {
        sizes.forEach { size ->
            if (!supportsParameterSet(size.parameterSet)) return@forEach
            logger.log { "parameterSet = ${size.parameterSet}" }

            val keyPair = algorithm.keyPairGenerator(size.parameterSet).generateKey()

            assertEquals(size.publicKeySize, keyPair.publicKey.encodeToByteArray(MLKEM.PublicKey.Format.RAW).size)
            if (supportsFormat(MLKEM.PublicKey.Format.DER)) {
                assertEquals(derSubjectPublicKeyInfoSize(size.publicKeySize), keyPair.publicKey.encodeToByteArray(MLKEM.PublicKey.Format.DER).size)
            }
            assertEquals(64, keyPair.privateKey.encodeToByteArray(MLKEM.PrivateKey.Format.RAW).size)
            if (supportsFormat(MLKEM.PrivateKey.Format.RAW.Expanded) && supportsExpandedPrivateKeyFromSeed()) {
                assertEquals(size.expandedPrivateKeySize, keyPair.privateKey.encodeToByteArray(MLKEM.PrivateKey.Format.RAW.Expanded).size)
            }

            val (sharedSecret, ciphertext) = keyPair.publicKey.keyEncapsulator().encapsulate()
            assertEquals(32, sharedSecret.size)
            assertEquals(size.ciphertextSize, ciphertext.size)
            assertContentEquals(sharedSecret, keyPair.privateKey.keyDecapsulator().decapsulate(ciphertext))
        }
    }

    @Test
    fun testEncapsulation() = testWithAlgorithm {
        MLKEM.ParameterSet.entries.forEach { parameterSet ->
            if (!supportsParameterSet(parameterSet)) return@forEach
            logger.log { "parameterSet = $parameterSet" }

            val keyPair = algorithm.keyPairGenerator(parameterSet).generateKey()
            val encapsulator = keyPair.publicKey.keyEncapsulator()
            val decapsulator = keyPair.privateKey.keyDecapsulator()

            val results = List(5) { encapsulator.encapsulate() }
            // encapsulation is randomized
            assertEquals(results.size, results.map { it.sharedSecret }.toSet().size)
            assertEquals(results.size, results.map { it.ciphertext }.toSet().size)

            results.forEach { (sharedSecret, ciphertext) ->
                assertContentEquals(sharedSecret, decapsulator.decapsulate(ciphertext))
                assertContentEquals(sharedSecret.toByteArray(), decapsulator.decapsulateToByteArrayBlocking(ciphertext.toByteArray()))
            }

            // implicit rejection: modified ciphertext produces a different (pseudo-random) shared secret
            val (sharedSecret, ciphertext) = results.first()
            val modifiedCiphertext = ciphertext.toByteArray().also { it[0] = (it[0].toInt() xor 1).toByte() }
            val rejectedSecret = decapsulator.decapsulateToByteArray(modifiedCiphertext)
            assertEquals(32, rejectedSecret.size)
            assertFalse(sharedSecret.toByteArray().contentEquals(rejectedSecret))
            assertContentEquals(rejectedSecret, decapsulator.decapsulateToByteArray(modifiedCiphertext))

            // wrong ciphertext size
            assertFails { decapsulator.decapsulateToByteArray(ciphertext.toByteArray().copyOf(ciphertext.size - 1)) }
        }
    }

    @Test
    fun testKeyEncoding() = testWithAlgorithm {
        MLKEM.ParameterSet.entries.forEach { parameterSet ->
            if (!supportsParameterSet(parameterSet)) return@forEach
            logger.log { "parameterSet = $parameterSet" }

            val keyPair = algorithm.keyPairGenerator(parameterSet).generateKey()
            val publicKeyDecoder = algorithm.publicKeyDecoder(parameterSet)
            val privateKeyDecoder = algorithm.privateKeyDecoder(parameterSet)
            val rawPublicKey = keyPair.publicKey.encodeToByteString(MLKEM.PublicKey.Format.RAW)
            val seed = keyPair.privateKey.encodeToByteString(MLKEM.PrivateKey.Format.RAW)

            assertContentEquals(rawPublicKey, keyPair.privateKey.getPublicKey().encodeToByteString(MLKEM.PublicKey.Format.RAW))

            listOf(
                MLKEM.PublicKey.Format.RAW,
                MLKEM.PublicKey.Format.DER,
                MLKEM.PublicKey.Format.PEM,
            ).forEach { format ->
                if (!supportsFormat(format)) return@forEach
                val decoded = publicKeyDecoder.decodeFromByteString(format, keyPair.publicKey.encodeToByteString(format))
                assertContentEquals(rawPublicKey, decoded.encodeToByteString(MLKEM.PublicKey.Format.RAW), "public key $format")
            }

            val (sharedSecret, ciphertext) = keyPair.publicKey.keyEncapsulator().encapsulate()

            listOf(
                MLKEM.PrivateKey.Format.RAW,
                MLKEM.PrivateKey.Format.RAW.Expanded,
                MLKEM.PrivateKey.Format.DER,
                MLKEM.PrivateKey.Format.PEM,
            ).forEach { format ->
                if (!supportsFormat(format)) return@forEach
                if (format == MLKEM.PrivateKey.Format.RAW.Expanded && !supportsExpandedPrivateKeyFromSeed()) return@forEach
                val decoded = privateKeyDecoder.decodeFromByteString(format, keyPair.privateKey.encodeToByteString(format))
                assertContentEquals(sharedSecret, decoded.keyDecapsulator().decapsulate(ciphertext), "private key $format")
                assertContentEquals(
                    rawPublicKey,
                    decoded.getPublicKey().encodeToByteString(MLKEM.PublicKey.Format.RAW),
                    "public key from private key $format"
                )
                if (format != MLKEM.PrivateKey.Format.RAW.Expanded) {
                    assertContentEquals(seed, decoded.encodeToByteString(MLKEM.PrivateKey.Format.RAW), "private key seed $format")
                }
            }

            // wrong sizes
            assertFails { publicKeyDecoder.decodeFromByteString(MLKEM.PublicKey.Format.RAW, rawPublicKey.substring(1)) }
            assertFails { privateKeyDecoder.decodeFromByteString(MLKEM.PrivateKey.Format.RAW, seed.substring(1)) }
        }
    }
}

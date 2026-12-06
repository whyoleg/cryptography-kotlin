/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.jdk.internal

import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.jdk.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import java.security.*
import java.security.spec.*

// Shared machinery for lattice-based algorithms (ML-KEM, ML-DSA) available in JCA since JDK 24 (JEP 496, JEP 497) and in recent JDK 17/21 updates
internal class JdkLatticeAlgorithm(
    private val state: JdkCryptographyState,
    private val algorithm: String,
) {
    private val keyPairGenerator = state.keyPairGenerator(algorithm)
    private val keyFactory = state.keyFactory(algorithm)

    fun generateKeyPair(parameterSetName: String, random: SecureRandom = state.secureRandom): JKeyPair = keyPairGenerator.use {
        it.initialize(NamedParameterSpec(parameterSetName), random)
        it.generateKeyPair()
    }

    // JCA doesn't provide a way to derive a key pair from a seed directly,
    // but key generation consumes exactly the seed from the given random
    fun generateKeyPairFromSeed(parameterSetName: String, oid: ObjectIdentifier, seed: ByteArray): JKeyPair {
        val keyPair = generateKeyPair(parameterSetName, FixedSecureRandom(seed))
        check(decodeLatticePrivateKey(oid, keyPair.private).seed?.contentEquals(seed) == true) {
            "Failed to regenerate $algorithm key pair from seed"
        }
        return keyPair
    }

    fun decodePublicKey(oid: ObjectIdentifier, rawPublicKey: ByteArray): JPublicKey = keyFactory.use {
        it.generatePublic(X509EncodedKeySpec(wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(oid), rawPublicKey)))
    }

    fun decodePrivateKey(oid: ObjectIdentifier, seed: ByteArray?, expandedKey: ByteArray?): JPrivateKey = keyFactory.use {
        it.generatePrivate(PKCS8EncodedKeySpec(encodeLatticePrivateKeyInfo(oid, seed, expandedKey)))
    }
}

// checks that all JCA services and classes required for the algorithm are available
internal inline fun JdkCryptographyState.isLatticeAlgorithmAvailable(
    algorithm: String,
    crossinline operation: JdkCryptographyState.() -> Any?,
): Boolean = isAvailable {
    // available since JDK 11
    val _ = NamedParameterSpec(algorithm)
    keyFactory(algorithm).use {}
    keyPairGenerator(algorithm).use {}
    operation()
}

// JDK keeps the private key representation (seed, expandedKey or both) used during generation or decoding
internal fun decodeLatticePrivateKey(oid: ObjectIdentifier, key: JPrivateKey): LatticePrivateKey =
    decodeLatticePrivateKeyInfo(oid, key.encoded)

internal fun encodeLatticePublicKey(oid: ObjectIdentifier, key: JPublicKey): ByteArray =
    unwrapSubjectPublicKeyInfo(oid, key.encoded)

// used for deterministic signing: FIPS 204 deterministic variant of ML-DSA uses zero randomness
internal object ZeroSecureRandom : SecureRandom(ZeroSecureRandomSpi, null)

private object ZeroSecureRandomSpi : SecureRandomSpi() {
    override fun engineSetSeed(seed: ByteArray): Unit = throw UnsupportedOperationException()
    override fun engineGenerateSeed(numBytes: Int): ByteArray = throw UnsupportedOperationException()
    override fun engineNextBytes(bytes: ByteArray): Unit = bytes.fill(0)
}

// returns bytes from the seed and fails, if more bytes are requested
private class FixedSecureRandom(seed: ByteArray) : SecureRandom(FixedSecureRandomSpi(seed), null)

private class FixedSecureRandomSpi(private val seed: ByteArray) : SecureRandomSpi() {
    private var offset = 0

    override fun engineSetSeed(seed: ByteArray): Unit = throw UnsupportedOperationException()
    override fun engineGenerateSeed(numBytes: Int): ByteArray = throw UnsupportedOperationException()

    override fun engineNextBytes(bytes: ByteArray) {
        check(offset + bytes.size <= seed.size) { "Seed is exhausted" }
        seed.copyInto(bytes, 0, offset, offset + bytes.size)
        offset += bytes.size
    }
}

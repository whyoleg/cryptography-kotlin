/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.jdk.algorithms

import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.jdk.*
import dev.whyoleg.cryptography.providers.jdk.internal.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.io.bytestring.*

// available since JDK 24 (JEP 496) and in recent JDK 17/21 updates
internal class JdkMlKem(private val state: JdkCryptographyState) : MLKEM {
    private val lattice = JdkLatticeAlgorithm(state, "ML-KEM")

    // KEM instances are immutable and thread-safe
    private val kem by lazy { state.kem("ML-KEM") }

    override fun publicKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> =
        PublicKeyDecoder(parameterSet)

    override fun privateKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> =
        PrivateKeyDecoder(parameterSet)

    override fun keyPairGenerator(parameterSet: MLKEM.ParameterSet): KeyGenerator<MLKEM.KeyPair> =
        KeyPairGenerator(parameterSet)

    private val MLKEM.ParameterSet.algorithmName: String
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> "ML-KEM-512"
            MLKEM.ParameterSet.MLKEM768  -> "ML-KEM-768"
            MLKEM.ParameterSet.MLKEM1024 -> "ML-KEM-1024"
        }

    private val MLKEM.ParameterSet.oid: ObjectIdentifier
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> ObjectIdentifier.MLKEM512
            MLKEM.ParameterSet.MLKEM768  -> ObjectIdentifier.MLKEM768
            MLKEM.ParameterSet.MLKEM1024 -> ObjectIdentifier.MLKEM1024
        }

    // `k` parameter from FIPS 203
    private val MLKEM.ParameterSet.k: Int
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> 2
            MLKEM.ParameterSet.MLKEM768  -> 3
            MLKEM.ParameterSet.MLKEM1024 -> 4
        }

    private inner class PublicKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
    ) : Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLKEM.PublicKey.Format, bytes: ByteArray): MLKEM.PublicKey = when (format) {
            MLKEM.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLKEM.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLKEM.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        fun decodeRaw(bytes: ByteArray): MLKEM.PublicKey {
            // JDK validates the public key size lazily
            val expectedSize = 384 * parameterSet.k + 32
            require(bytes.size == expectedSize) { "Invalid ML-KEM public key size: expected $expectedSize bytes, but was ${bytes.size}" }
            return MlKemPublicKey(parameterSet, lattice.decodePublicKey(parameterSet.oid, bytes))
        }
    }

    private inner class PrivateKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
    ) : Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: MLKEM.PrivateKey.Format, bytes: ByteArray): MLKEM.PrivateKey = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLKEM.PrivateKey.Format.RAW.Expanded -> decodeExpanded(bytes)
            MLKEM.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLKEM.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private fun decodeSeed(bytes: ByteArray): MLKEM.PrivateKey {
            require(bytes.size == SEED_SIZE) { "Invalid ML-KEM seed size: expected $SEED_SIZE bytes, but was ${bytes.size}" }
            return lattice.generateKeyPairFromSeed(parameterSet.algorithmName, parameterSet.oid, bytes).convert(parameterSet).privateKey
        }

        private fun decodeExpanded(bytes: ByteArray): MLKEM.PrivateKey {
            require(bytes.size != SEED_SIZE) { "Invalid ML-KEM expanded private key size" }
            return MlKemPrivateKey(parameterSet, lattice.decodePrivateKey(parameterSet.oid, null, bytes), null)
        }

        private fun decodeDer(bytes: ByteArray): MLKEM.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val seed = privateKey.seed ?: return decodeExpanded(privateKey.expandedKey!!)
            if (privateKey.expandedKey == null) return decodeSeed(seed)

            require(seed.size == SEED_SIZE) { "Invalid ML-KEM seed size: expected $SEED_SIZE bytes, but was ${seed.size}" }
            val keyPair = lattice.generateKeyPairFromSeed(parameterSet.algorithmName, parameterSet.oid, seed).convert(parameterSet)
            // JCA doesn't allow getting the expanded key from the seed, so we check that public keys match
            val publicKey = keyPair.publicKey.encodeToByteArrayBlocking(MLKEM.PublicKey.Format.RAW)
            require(publicKey.contentEquals(parameterSet.publicKeyFromExpanded(privateKey.expandedKey!!))) {
                "ML-KEM seed doesn't match expanded private key"
            }
            return MlKemPrivateKey(
                parameterSet = parameterSet,
                key = lattice.decodePrivateKey(parameterSet.oid, seed, privateKey.expandedKey),
                publicKey = keyPair.publicKey
            )
        }
    }

    // FIPS 203: dk = dk_PKE (384 * k) || ek (384 * k + 32) || H(ek) (32) || z (32)
    private fun MLKEM.ParameterSet.publicKeyFromExpanded(expandedKey: ByteArray): ByteArray {
        val start = 384 * k
        val end = start + 384 * k + 32
        require(expandedKey.size == end + 64) { "Invalid ML-KEM expanded private key size" }
        return expandedKey.copyOfRange(start, end)
    }

    private inner class KeyPairGenerator(
        private val parameterSet: MLKEM.ParameterSet,
    ) : KeyGenerator<MLKEM.KeyPair> {
        override fun generateKeyBlocking(): MLKEM.KeyPair =
            lattice.generateKeyPair(parameterSet.algorithmName).convert(parameterSet)
    }

    private fun JKeyPair.convert(parameterSet: MLKEM.ParameterSet): MLKEM.KeyPair {
        val publicKey = MlKemPublicKey(parameterSet, public)
        return MlKemKeyPair(publicKey, MlKemPrivateKey(parameterSet, private, publicKey))
    }

    private class MlKemKeyPair(
        override val publicKey: MLKEM.PublicKey,
        override val privateKey: MLKEM.PrivateKey,
    ) : MLKEM.KeyPair

    private inner class MlKemPublicKey(
        private val parameterSet: MLKEM.ParameterSet,
        private val key: JPublicKey,
    ) : MLKEM.PublicKey {
        override fun keyEncapsulator(): KeyEncapsulator = object : KeyEncapsulator {
            private val encapsulator = kem.newEncapsulator(key, state.secureRandom)

            override fun encapsulateBlocking(): KeyEncapsulationResult {
                val encapsulated = encapsulator.encapsulate()
                return KeyEncapsulationResult(
                    sharedSecret = ByteString(encapsulated.key().encoded),
                    ciphertext = ByteString(encapsulated.encapsulation())
                )
            }
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PublicKey.Format): ByteArray = when (format) {
            MLKEM.PublicKey.Format.RAW -> encodeLatticePublicKey(parameterSet.oid, key)
            MLKEM.PublicKey.Format.DER -> encodeDer()
            MLKEM.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), encodeLatticePublicKey(parameterSet.oid, key))
    }

    private inner class MlKemPrivateKey(
        private val parameterSet: MLKEM.ParameterSet,
        private val key: JPrivateKey,
        private var publicKey: MLKEM.PublicKey?,
    ) : MLKEM.PrivateKey {
        private val latticeKey by lazy { decodeLatticePrivateKey(parameterSet.oid, key) }

        override fun getPublicKeyBlocking(): MLKEM.PublicKey {
            if (publicKey == null) {
                val seed = latticeKey.seed
                publicKey = when (seed) {
                    null -> PublicKeyDecoder(parameterSet).decodeRaw(parameterSet.publicKeyFromExpanded(latticeKey.expandedKey!!))
                    else -> lattice.generateKeyPairFromSeed(parameterSet.algorithmName, parameterSet.oid, seed).convert(parameterSet).publicKey
                }
            }
            return publicKey!!
        }

        override fun keyDecapsulator(): KeyDecapsulator = object : KeyDecapsulator {
            private val decapsulator = kem.newDecapsulator(key)

            override fun decapsulateToByteArrayBlocking(ciphertext: ByteArray): ByteArray =
                decapsulator.decapsulate(ciphertext).encoded
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PrivateKey.Format): ByteArray = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> checkNotNull(latticeKey.seed) { "ML-KEM private key seed is not available" }
            MLKEM.PrivateKey.Format.RAW.Expanded -> checkNotNull(latticeKey.expandedKey) {
                "ML-KEM expanded private key is not available: JDK provider supports it only for keys decoded from the expanded private key"
            }
            MLKEM.PrivateKey.Format.DER          -> encodeDer()
            MLKEM.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, latticeKey.seed, latticeKey.expandedKey)
    }

    private companion object {
        const val SEED_SIZE = 64
    }
}

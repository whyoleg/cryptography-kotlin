/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.jdk.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.base.algorithms.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.jdk.*
import dev.whyoleg.cryptography.providers.jdk.internal.*
import dev.whyoleg.cryptography.providers.jdk.operations.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*

// available since JDK 24 (JEP 497) and in recent JDK 17/21 updates
// JCA supports only pure ML-DSA with an empty context
internal class JdkMlDsa(private val state: JdkCryptographyState) : MLDSA {
    private val lattice = JdkLatticeAlgorithm(state, "ML-DSA")

    override fun publicKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> =
        PublicKeyDecoder(parameterSet)

    override fun privateKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> =
        PrivateKeyDecoder(parameterSet)

    override fun keyPairGenerator(parameterSet: MLDSA.ParameterSet): KeyGenerator<MLDSA.KeyPair> =
        KeyPairGenerator(parameterSet)

    private val MLDSA.ParameterSet.algorithmName: String
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> "ML-DSA-44"
            MLDSA.ParameterSet.MLDSA65 -> "ML-DSA-65"
            MLDSA.ParameterSet.MLDSA87 -> "ML-DSA-87"
        }

    private val MLDSA.ParameterSet.oid: ObjectIdentifier
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> ObjectIdentifier.MLDSA44
            MLDSA.ParameterSet.MLDSA65 -> ObjectIdentifier.MLDSA65
            MLDSA.ParameterSet.MLDSA87 -> ObjectIdentifier.MLDSA87
        }

    private val MLDSA.ParameterSet.publicKeySize: Int
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> 1312
            MLDSA.ParameterSet.MLDSA65 -> 1952
            MLDSA.ParameterSet.MLDSA87 -> 2592
        }

    private val MLDSA.ParameterSet.signatureSize: Int
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> 2420
            MLDSA.ParameterSet.MLDSA65 -> 3309
            MLDSA.ParameterSet.MLDSA87 -> 4627
        }

    private inner class PublicKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PublicKey.Format, bytes: ByteArray): MLDSA.PublicKey = when (format) {
            MLDSA.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLDSA.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLDSA.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        fun decodeRaw(bytes: ByteArray): MLDSA.PublicKey {
            // JDK validates the public key size lazily
            val expectedSize = parameterSet.publicKeySize
            require(bytes.size == expectedSize) { "Invalid ML-DSA public key size: expected $expectedSize bytes, but was ${bytes.size}" }
            return MlDsaPublicKey(parameterSet, lattice.decodePublicKey(parameterSet.oid, bytes))
        }

        fun fromPrivateKey(privateKey: JPrivateKey): MLDSA.PublicKey {
            return JdkExtensions.derivePublicKey(privateKey)?.let { decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, it)) }
                ?: JdkExtensions.publicKeyDerivationNotSupported("ML-DSA keys decoded from the expanded private key")
        }
    }

    private inner class PrivateKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PrivateKey.Format, bytes: ByteArray): MLDSA.PrivateKey = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLDSA.PrivateKey.Format.RAW.Expanded -> decodeExpanded(bytes)
            MLDSA.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLDSA.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private fun generateFromSeed(seed: ByteArray): MLDSA.KeyPair {
            require(seed.size == SEED_SIZE) { "Invalid ML-DSA seed size: expected $SEED_SIZE bytes, but was ${seed.size}" }
            return lattice.generateKeyPairFromSeed(parameterSet.algorithmName, parameterSet.oid, seed).convert(parameterSet)
        }

        private fun decodeSeed(bytes: ByteArray): MLDSA.PrivateKey = generateFromSeed(bytes).privateKey

        private fun decodeExpanded(bytes: ByteArray): MLDSA.PrivateKey {
            require(bytes.size != SEED_SIZE) { "Invalid ML-DSA expanded private key size" }
            return MlDsaPrivateKey(parameterSet, lattice.decodePrivateKey(parameterSet.oid, null, bytes), null)
        }

        private fun decodeDer(bytes: ByteArray): MLDSA.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val seed = privateKey.seed ?: return decodeExpanded(privateKey.expandedKey!!)
            val expandedKey = privateKey.expandedKey ?: return decodeSeed(seed)

            val keyPair = generateFromSeed(seed)
            // JCA doesn't allow getting the expanded key from the seed,
            // so we check that `rho`, which is a prefix of both public and expanded private keys, matches
            val publicKey = keyPair.publicKey.encodeToByteArrayBlocking(MLDSA.PublicKey.Format.RAW)
            require(expandedKey.size > RHO_SIZE && publicKey.copyOf(RHO_SIZE).contentEquals(expandedKey.copyOf(RHO_SIZE))) {
                "ML-DSA seed doesn't match expanded private key"
            }
            return MlDsaPrivateKey(
                parameterSet = parameterSet,
                key = lattice.decodePrivateKey(parameterSet.oid, seed, expandedKey),
                publicKey = keyPair.publicKey
            )
        }
    }

    private inner class KeyPairGenerator(
        private val parameterSet: MLDSA.ParameterSet,
    ) : KeyGenerator<MLDSA.KeyPair> {
        override fun generateKeyBlocking(): MLDSA.KeyPair =
            lattice.generateKeyPair(parameterSet.algorithmName).convert(parameterSet)
    }

    private fun JKeyPair.convert(parameterSet: MLDSA.ParameterSet): MLDSA.KeyPair {
        val publicKey = MlDsaPublicKey(parameterSet, public)
        return MlDsaKeyPair(publicKey, MlDsaPrivateKey(parameterSet, private, publicKey))
    }

    private class MlDsaKeyPair(
        override val publicKey: MLDSA.PublicKey,
        override val privateKey: MLDSA.PrivateKey,
    ) : MLDSA.KeyPair

    private inner class MlDsaPublicKey(
        private val parameterSet: MLDSA.ParameterSet,
        private val key: JPublicKey,
    ) : MLDSA.PublicKey {
        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier {
            validateSignatureOptions(context, preHashDigest)
            return JdkSignatureVerifier(state, key, "ML-DSA", null, parameterSet.signatureSize)
        }

        override fun encodeToByteArrayBlocking(format: MLDSA.PublicKey.Format): ByteArray = when (format) {
            MLDSA.PublicKey.Format.RAW -> encodeLatticePublicKey(parameterSet.oid, key)
            MLDSA.PublicKey.Format.DER -> encodeDer()
            MLDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), encodeLatticePublicKey(parameterSet.oid, key))
    }

    private inner class MlDsaPrivateKey(
        private val parameterSet: MLDSA.ParameterSet,
        private val key: JPrivateKey,
        private var publicKey: MLDSA.PublicKey?,
    ) : MLDSA.PrivateKey {
        private val latticeKey by lazy { decodeLatticePrivateKey(parameterSet.oid, key) }

        override fun getPublicKeyBlocking(): MLDSA.PublicKey {
            if (publicKey == null) {
                val seed = latticeKey.seed
                publicKey = when (seed) {
                    null -> PublicKeyDecoder(parameterSet).fromPrivateKey(key)
                    else -> lattice.generateKeyPairFromSeed(parameterSet.algorithmName, parameterSet.oid, seed).convert(parameterSet).publicKey
                }
            }
            return publicKey!!
        }

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator {
            validateSignatureOptions(context, preHashDigest)
            return JdkSignatureGenerator(
                state = state,
                key = key,
                algorithm = "ML-DSA",
                parameters = null,
                // deterministic variant of ML-DSA uses zero randomness
                random = if (deterministic) ZeroSecureRandom else null
            )
        }

        override fun encodeToByteArrayBlocking(format: MLDSA.PrivateKey.Format): ByteArray = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> checkNotNull(latticeKey.seed) { "ML-DSA private key seed is not available" }
            MLDSA.PrivateKey.Format.RAW.Expanded -> checkNotNull(latticeKey.expandedKey) {
                "ML-DSA expanded private key is not available: JDK provider supports it only for keys decoded from the expanded private key"
            }
            MLDSA.PrivateKey.Format.DER          -> encodeDer()
            MLDSA.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, latticeKey.seed, latticeKey.expandedKey)
    }

    private fun validateSignatureOptions(context: ByteArray, preHashDigest: CryptographyAlgorithmId<Digest>?) {
        validateSignatureContext(context)
        if (context.isNotEmpty()) error("ML-DSA signature context is not supported by JDK provider")
        if (preHashDigest != null) error("HashML-DSA (pre-hash) is not supported by JDK provider")
    }

    private companion object {
        const val SEED_SIZE = 32
        const val RHO_SIZE = 32
    }
}

/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle.algorithms

import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.bouncycastle.internal.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.io.bytestring.*
import org.bouncycastle.crypto.generators.*
import org.bouncycastle.crypto.kems.*
import org.bouncycastle.crypto.params.*

internal object BcMlKem : MLKEM {
    override fun publicKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> =
        PublicKeyDecoder(parameterSet)

    override fun privateKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> =
        PrivateKeyDecoder(parameterSet)

    override fun keyPairGenerator(parameterSet: MLKEM.ParameterSet): KeyGenerator<MLKEM.KeyPair> =
        KeyPairGenerator(parameterSet)

    private val MLKEM.ParameterSet.parameters: MLKEMParameters
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> MLKEMParameters.ml_kem_512
            MLKEM.ParameterSet.MLKEM768  -> MLKEMParameters.ml_kem_768
            MLKEM.ParameterSet.MLKEM1024 -> MLKEMParameters.ml_kem_1024
        }

    private val MLKEM.ParameterSet.oid: ObjectIdentifier
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> ObjectIdentifier.MLKEM512
            MLKEM.ParameterSet.MLKEM768  -> ObjectIdentifier.MLKEM768
            MLKEM.ParameterSet.MLKEM1024 -> ObjectIdentifier.MLKEM1024
        }

    private const val SEED_SIZE = 64

    private class PublicKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
    ) : Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLKEM.PublicKey.Format, bytes: ByteArray): MLKEM.PublicKey = when (format) {
            MLKEM.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLKEM.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLKEM.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): MLKEM.PublicKey =
            MlKemPublicKey(parameterSet, MLKEMPublicKeyParameters(parameterSet.parameters, bytes))
    }

    private class PrivateKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
    ) : Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: MLKEM.PrivateKey.Format, bytes: ByteArray): MLKEM.PrivateKey = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLKEM.PrivateKey.Format.RAW.Expanded -> decodeExpanded(bytes)
            MLKEM.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLKEM.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private fun decodeSeed(bytes: ByteArray): MLKEM.PrivateKey {
            requireSize(bytes, SEED_SIZE, "ML-KEM seed")
            return MlKemPrivateKey(parameterSet, MLKEMPrivateKeyParameters(parameterSet.parameters, bytes))
        }

        private fun decodeExpanded(bytes: ByteArray): MLKEM.PrivateKey {
            require(bytes.size != SEED_SIZE) { "Invalid ML-KEM expanded private key size" }
            return MlKemPrivateKey(parameterSet, MLKEMPrivateKeyParameters(parameterSet.parameters, bytes))
        }

        private fun decodeDer(bytes: ByteArray): MLKEM.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val seed = privateKey.seed ?: return decodeExpanded(privateKey.expandedKey!!)
            val key = decodeSeed(seed) as MlKemPrivateKey
            if (privateKey.expandedKey != null) {
                require(key.key.encoded.contentEquals(privateKey.expandedKey)) { "ML-KEM seed doesn't match expanded private key" }
            }
            return key
        }
    }

    private class KeyPairGenerator(
        private val parameterSet: MLKEM.ParameterSet,
    ) : KeyGenerator<MLKEM.KeyPair> {
        override fun generateKeyBlocking(): MLKEM.KeyPair {
            val generator = MLKEMKeyPairGenerator()
            generator.init(MLKEMKeyGenerationParameters(secureRandom, parameterSet.parameters))
            val keyPair = generator.generateKeyPair()
            val publicKey = MlKemPublicKey(parameterSet, keyPair.public as MLKEMPublicKeyParameters)
            val privateKey = MlKemPrivateKey(parameterSet, keyPair.private as MLKEMPrivateKeyParameters, publicKey)
            return MlKemKeyPair(publicKey, privateKey)
        }
    }

    private class MlKemKeyPair(
        override val publicKey: MLKEM.PublicKey,
        override val privateKey: MLKEM.PrivateKey,
    ) : MLKEM.KeyPair

    private class MlKemPublicKey(
        private val parameterSet: MLKEM.ParameterSet,
        val key: MLKEMPublicKeyParameters,
    ) : MLKEM.PublicKey {
        override fun keyEncapsulator(): KeyEncapsulator = object : KeyEncapsulator {
            override fun encapsulateBlocking(): KeyEncapsulationResult {
                val result = MLKEMGenerator(secureRandom).generateEncapsulated(key)
                return KeyEncapsulationResult(
                    sharedSecret = ByteString(result.secret),
                    ciphertext = ByteString(result.encapsulation)
                )
            }
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PublicKey.Format): ByteArray = when (format) {
            MLKEM.PublicKey.Format.RAW -> key.encoded
            MLKEM.PublicKey.Format.DER -> encodeDer()
            MLKEM.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), key.encoded)
    }

    private class MlKemPrivateKey(
        private val parameterSet: MLKEM.ParameterSet,
        val key: MLKEMPrivateKeyParameters,
        private val publicKey: MLKEM.PublicKey = MlKemPublicKey(parameterSet, key.publicKeyParameters),
    ) : MLKEM.PrivateKey {
        override fun getPublicKeyBlocking(): MLKEM.PublicKey = publicKey

        override fun keyDecapsulator(): KeyDecapsulator = object : KeyDecapsulator {
            override fun decapsulateToByteArrayBlocking(ciphertext: ByteArray): ByteArray {
                val extractor = MLKEMExtractor(key)
                requireSize(ciphertext, extractor.encapsulationLength, "ML-KEM ciphertext")
                return extractor.extractSecret(ciphertext)
            }
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PrivateKey.Format): ByteArray = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> checkNotNull(key.seed) { "ML-KEM private key seed is not available" }
            MLKEM.PrivateKey.Format.RAW.Expanded -> key.encoded
            MLKEM.PrivateKey.Format.DER          -> encodeDer()
            MLKEM.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, key.seed, key.encoded)
    }
}

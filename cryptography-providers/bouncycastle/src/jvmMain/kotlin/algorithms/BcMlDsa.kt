/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.base.algorithms.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.bouncycastle.internal.*
import dev.whyoleg.cryptography.providers.bouncycastle.operations.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import org.bouncycastle.crypto.CipherParameters
import org.bouncycastle.crypto.digests.*
import org.bouncycastle.crypto.generators.*
import org.bouncycastle.crypto.params.*
import org.bouncycastle.crypto.signers.*

internal object BcMlDsa : MLDSA {
    override fun publicKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> =
        PublicKeyDecoder(parameterSet)

    override fun privateKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> =
        PrivateKeyDecoder(parameterSet)

    override fun keyPairGenerator(parameterSet: MLDSA.ParameterSet): KeyGenerator<MLDSA.KeyPair> =
        KeyPairGenerator(parameterSet)

    private val MLDSA.ParameterSet.parameters: MLDSAParameters
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> MLDSAParameters.ml_dsa_44
            MLDSA.ParameterSet.MLDSA65 -> MLDSAParameters.ml_dsa_65
            MLDSA.ParameterSet.MLDSA87 -> MLDSAParameters.ml_dsa_87
        }

    private val MLDSA.ParameterSet.oid: ObjectIdentifier
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> ObjectIdentifier.MLDSA44
            MLDSA.ParameterSet.MLDSA65 -> ObjectIdentifier.MLDSA65
            MLDSA.ParameterSet.MLDSA87 -> ObjectIdentifier.MLDSA87
        }

    private const val SEED_SIZE = 32
    private const val MU_SIZE = 64

    private class PublicKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PublicKey.Format, bytes: ByteArray): MLDSA.PublicKey = when (format) {
            MLDSA.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLDSA.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLDSA.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): MLDSA.PublicKey =
            MlDsaPublicKey(parameterSet, MLDSAPublicKeyParameters(parameterSet.parameters, bytes))
    }

    private class PrivateKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PrivateKey.Format, bytes: ByteArray): MLDSA.PrivateKey = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLDSA.PrivateKey.Format.RAW.Expanded -> decodeExpanded(bytes)
            MLDSA.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLDSA.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private fun decodeSeed(bytes: ByteArray): MlDsaPrivateKey {
            requireSize(bytes, SEED_SIZE, "ML-DSA seed")
            return MlDsaPrivateKey(parameterSet, MLDSAPrivateKeyParameters(parameterSet.parameters, bytes))
        }

        private fun decodeExpanded(bytes: ByteArray): MlDsaPrivateKey {
            require(bytes.size != SEED_SIZE) { "Invalid ML-DSA expanded private key size" }
            return MlDsaPrivateKey(parameterSet, MLDSAPrivateKeyParameters(parameterSet.parameters, bytes))
        }

        private fun decodeDer(bytes: ByteArray): MLDSA.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val seed = privateKey.seed ?: return decodeExpanded(privateKey.expandedKey!!)
            val key = decodeSeed(seed)
            if (privateKey.expandedKey != null) {
                require(key.key.encoded.contentEquals(privateKey.expandedKey)) { "ML-DSA seed doesn't match expanded private key" }
            }
            return key
        }
    }

    private class KeyPairGenerator(
        private val parameterSet: MLDSA.ParameterSet,
    ) : KeyGenerator<MLDSA.KeyPair> {
        override fun generateKeyBlocking(): MLDSA.KeyPair {
            val generator = MLDSAKeyPairGenerator()
            generator.init(MLDSAKeyGenerationParameters(secureRandom, parameterSet.parameters))
            val keyPair = generator.generateKeyPair()
            val publicKey = MlDsaPublicKey(parameterSet, keyPair.public as MLDSAPublicKeyParameters)
            val privateKey = MlDsaPrivateKey(parameterSet, keyPair.private as MLDSAPrivateKeyParameters, publicKey)
            return MlDsaKeyPair(publicKey, privateKey)
        }
    }

    private class MlDsaKeyPair(
        override val publicKey: MLDSA.PublicKey,
        override val privateKey: MLDSA.PrivateKey,
    ) : MLDSA.KeyPair

    private class MlDsaPublicKey(
        private val parameterSet: MLDSA.ParameterSet,
        val key: MLDSAPublicKeyParameters,
    ) : MLDSA.PublicKey {
        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier {
            validateSignatureContext(context)
            return when (preHashDigest) {
                null -> PureVerifier(key, context.copyOf())
                else -> PreHashVerifier(key, preHashMessagePrefix(context, preHashDigest), preHashDigest)
            }
        }

        override fun encodeToByteArrayBlocking(format: MLDSA.PublicKey.Format): ByteArray = when (format) {
            MLDSA.PublicKey.Format.RAW -> key.encoded
            MLDSA.PublicKey.Format.DER -> encodeDer()
            MLDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), key.encoded)
    }

    private class MlDsaPrivateKey(
        private val parameterSet: MLDSA.ParameterSet,
        val key: MLDSAPrivateKeyParameters,
        private val publicKey: MlDsaPublicKey = MlDsaPublicKey(parameterSet, key.publicKeyParameters),
    ) : MLDSA.PrivateKey {
        override fun getPublicKeyBlocking(): MLDSA.PublicKey = publicKey

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator {
            validateSignatureContext(context)
            return when (preHashDigest) {
                null -> PureGenerator(key, context.copyOf(), deterministic)
                else -> PreHashGenerator(key, publicKey.key, preHashMessagePrefix(context, preHashDigest), preHashDigest, deterministic)
            }
        }

        override fun encodeToByteArrayBlocking(format: MLDSA.PrivateKey.Format): ByteArray = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> checkNotNull(key.seed) { "ML-DSA private key seed is not available" }
            MLDSA.PrivateKey.Format.RAW.Expanded -> key.encoded
            MLDSA.PrivateKey.Format.DER          -> encodeDer()
            MLDSA.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, key.seed, key.encoded)
    }

    private fun signingParameters(key: MLDSAPrivateKeyParameters, deterministic: Boolean): CipherParameters =
        if (deterministic) key else ParametersWithRandom(key, secureRandom)

    private class PureGenerator(
        private val key: MLDSAPrivateKeyParameters,
        private val context: ByteArray,
        private val deterministic: Boolean,
    ) : SignatureGenerator {
        override fun createSignFunction(): SignFunction {
            val signer = MLDSASigner()
            signer.init(true, ParametersWithContext(signingParameters(key, deterministic), context))
            return BcSignFunction(
                update = signer::update,
                sign = signer::generateSignature,
                reset = signer::reset
            )
        }
    }

    private class PureVerifier(
        private val key: MLDSAPublicKeyParameters,
        private val context: ByteArray,
    ) : SignatureVerifier {
        override fun createVerifyFunction(): VerifyFunction {
            val signer = MLDSASigner()
            signer.init(false, ParametersWithContext(key, context))
            return BcVerifyFunction(
                update = signer::update,
                verify = signer::verifySignature,
                reset = signer::reset
            )
        }
    }

    // HashML-DSA (FIPS 204, Algorithm 4/5): mu = H(tr || M', 64), where tr = H(pk, 64) and M' = prefix || PH(M)
    private fun computeMu(publicKey: MLDSAPublicKeyParameters, prefix: ByteArray, digest: org.bouncycastle.crypto.Digest): ByteArray {
        val hash = digest.finish()
        val shake = SHAKEDigest(256)
        val publicKeyEncoded = publicKey.encoded
        shake.update(publicKeyEncoded, 0, publicKeyEncoded.size)
        val tr = ByteArray(MU_SIZE)
        shake.doFinal(tr, 0, tr.size)
        shake.update(tr, 0, tr.size)
        shake.update(prefix, 0, prefix.size)
        shake.update(hash, 0, hash.size)
        val mu = ByteArray(MU_SIZE)
        shake.doFinal(mu, 0, mu.size)
        return mu
    }

    private class PreHashGenerator(
        private val key: MLDSAPrivateKeyParameters,
        private val publicKey: MLDSAPublicKeyParameters,
        private val prefix: ByteArray,
        private val preHashDigest: CryptographyAlgorithmId<Digest>,
        private val deterministic: Boolean,
    ) : SignatureGenerator {
        override fun createSignFunction(): SignFunction {
            val signer = MLDSASigner()
            signer.init(true, signingParameters(key, deterministic))
            val digest = preHashDigest.bcDigest()
            return BcSignFunction(
                update = digest::update,
                sign = { signer.generateMuSignature(computeMu(publicKey, prefix, digest)) },
                reset = digest::reset
            )
        }
    }

    private class PreHashVerifier(
        private val key: MLDSAPublicKeyParameters,
        private val prefix: ByteArray,
        private val preHashDigest: CryptographyAlgorithmId<Digest>,
    ) : SignatureVerifier {
        override fun createVerifyFunction(): VerifyFunction {
            val signer = MLDSASigner()
            signer.init(false, key)
            val digest = preHashDigest.bcDigest()
            return BcVerifyFunction(
                update = digest::update,
                verify = { signer.verifyMuSignature(computeMu(key, prefix, digest), it) },
                reset = digest::reset
            )
        }
    }
}

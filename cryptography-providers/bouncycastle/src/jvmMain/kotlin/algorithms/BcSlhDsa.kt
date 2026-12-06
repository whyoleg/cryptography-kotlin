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
import dev.whyoleg.cryptography.providers.base.operations.*
import dev.whyoleg.cryptography.providers.bouncycastle.internal.*
import dev.whyoleg.cryptography.providers.bouncycastle.operations.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import org.bouncycastle.crypto.generators.*
import org.bouncycastle.crypto.params.*
import org.bouncycastle.crypto.signers.slhdsa.*

internal object BcSlhDsa : SLHDSA {
    override fun publicKeyDecoder(parameterSet: SLHDSA.ParameterSet): Decoder<SLHDSA.PublicKey.Format, SLHDSA.PublicKey> =
        PublicKeyDecoder(resolve(parameterSet))

    override fun privateKeyDecoder(parameterSet: SLHDSA.ParameterSet): Decoder<SLHDSA.PrivateKey.Format, SLHDSA.PrivateKey> =
        PrivateKeyDecoder(resolve(parameterSet))

    override fun keyPairGenerator(parameterSet: SLHDSA.ParameterSet): KeyGenerator<SLHDSA.KeyPair> =
        KeyPairGenerator(resolve(parameterSet))

    private class Parameters(
        val parameters: SLHDSAParameters,
        val oid: ObjectIdentifier,
    )

    private fun resolve(parameterSet: SLHDSA.ParameterSet): Parameters = when (parameterSet) {
        SLHDSA.ParameterSet.SHA2_128s  -> Parameters(SLHDSAParameters.sha2_128s, ObjectIdentifier.SLHDSA_SHA2_128s)
        SLHDSA.ParameterSet.SHA2_128f  -> Parameters(SLHDSAParameters.sha2_128f, ObjectIdentifier.SLHDSA_SHA2_128f)
        SLHDSA.ParameterSet.SHA2_192s  -> Parameters(SLHDSAParameters.sha2_192s, ObjectIdentifier.SLHDSA_SHA2_192s)
        SLHDSA.ParameterSet.SHA2_192f  -> Parameters(SLHDSAParameters.sha2_192f, ObjectIdentifier.SLHDSA_SHA2_192f)
        SLHDSA.ParameterSet.SHA2_256s  -> Parameters(SLHDSAParameters.sha2_256s, ObjectIdentifier.SLHDSA_SHA2_256s)
        SLHDSA.ParameterSet.SHA2_256f  -> Parameters(SLHDSAParameters.sha2_256f, ObjectIdentifier.SLHDSA_SHA2_256f)
        SLHDSA.ParameterSet.SHAKE_128s -> Parameters(SLHDSAParameters.shake_128s, ObjectIdentifier.SLHDSA_SHAKE_128s)
        SLHDSA.ParameterSet.SHAKE_128f -> Parameters(SLHDSAParameters.shake_128f, ObjectIdentifier.SLHDSA_SHAKE_128f)
        SLHDSA.ParameterSet.SHAKE_192s -> Parameters(SLHDSAParameters.shake_192s, ObjectIdentifier.SLHDSA_SHAKE_192s)
        SLHDSA.ParameterSet.SHAKE_192f -> Parameters(SLHDSAParameters.shake_192f, ObjectIdentifier.SLHDSA_SHAKE_192f)
        SLHDSA.ParameterSet.SHAKE_256s -> Parameters(SLHDSAParameters.shake_256s, ObjectIdentifier.SLHDSA_SHAKE_256s)
        SLHDSA.ParameterSet.SHAKE_256f -> Parameters(SLHDSAParameters.shake_256f, ObjectIdentifier.SLHDSA_SHAKE_256f)
        else                           -> throw IllegalArgumentException("Unsupported SLH-DSA parameter set: $parameterSet")
    }

    private class PublicKeyDecoder(
        private val parameters: Parameters,
    ) : Decoder<SLHDSA.PublicKey.Format, SLHDSA.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: SLHDSA.PublicKey.Format, bytes: ByteArray): SLHDSA.PublicKey = when (format) {
            SLHDSA.PublicKey.Format.RAW -> decodeRaw(bytes)
            SLHDSA.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameters.oid, bytes))
            SLHDSA.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameters.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): SLHDSA.PublicKey {
            requireSize(bytes, 2 * parameters.parameters.n, "SLH-DSA public key")
            return SlhDsaPublicKey(parameters, SLHDSAPublicKeyParameters(parameters.parameters, bytes))
        }
    }

    private class PrivateKeyDecoder(
        private val parameters: Parameters,
    ) : Decoder<SLHDSA.PrivateKey.Format, SLHDSA.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: SLHDSA.PrivateKey.Format, bytes: ByteArray): SLHDSA.PrivateKey = when (format) {
            SLHDSA.PrivateKey.Format.RAW -> decodeRaw(bytes)
            SLHDSA.PrivateKey.Format.DER -> decodeRaw(unwrapPrivateKeyInfo(parameters.oid, bytes))
            SLHDSA.PrivateKey.Format.PEM -> decodeRaw(unwrapPrivateKeyInfo(parameters.oid, unwrapPem(PemLabel.PrivateKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): SLHDSA.PrivateKey {
            requireSize(bytes, 4 * parameters.parameters.n, "SLH-DSA private key")
            return SlhDsaPrivateKey(parameters, SLHDSAPrivateKeyParameters(parameters.parameters, bytes))
        }
    }

    private class KeyPairGenerator(
        private val parameters: Parameters,
    ) : KeyGenerator<SLHDSA.KeyPair> {
        override fun generateKeyBlocking(): SLHDSA.KeyPair {
            val generator = SLHDSAKeyPairGenerator()
            generator.init(SLHDSAKeyGenerationParameters(secureRandom, parameters.parameters))
            val keyPair = generator.generateKeyPair()
            val publicKey = SlhDsaPublicKey(parameters, keyPair.public as SLHDSAPublicKeyParameters)
            val privateKey = SlhDsaPrivateKey(parameters, keyPair.private as SLHDSAPrivateKeyParameters, publicKey)
            return SlhDsaKeyPair(publicKey, privateKey)
        }
    }

    private class SlhDsaKeyPair(
        override val publicKey: SLHDSA.PublicKey,
        override val privateKey: SLHDSA.PrivateKey,
    ) : SLHDSA.KeyPair

    private class SlhDsaPublicKey(
        private val parameters: Parameters,
        val key: SLHDSAPublicKeyParameters,
    ) : SLHDSA.PublicKey {
        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier {
            val verify = { prefix: ByteArray, message: ByteArray, signature: ByteArray ->
                SLHDSAEngine.internalVerifySignature(key.parameters, key.seed, key.root, prefix, message, signature)
            }
            return when (preHashDigest) {
                null -> {
                    val prefix = pureMessagePrefix(context)
                    BcSignatureVerifier {
                        AccumulatingVerifyFunction { data, signature ->
                            if (verify(prefix, data, signature)) null else "signature verification failed"
                        }
                    }
                }
                else -> {
                    val prefix = preHashMessagePrefix(context, preHashDigest)
                    BcSignatureVerifier {
                        val digest = preHashDigest.bcDigest()
                        BcVerifyFunction(
                            update = digest::update,
                            verify = { verify(prefix, digest.finish(), it) },
                            reset = digest::reset
                        )
                    }
                }
            }
        }

        override fun encodeToByteArrayBlocking(format: SLHDSA.PublicKey.Format): ByteArray = when (format) {
            SLHDSA.PublicKey.Format.RAW -> key.encoded
            SLHDSA.PublicKey.Format.DER -> encodeDer()
            SLHDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameters.oid), key.encoded)
    }

    private class SlhDsaPrivateKey(
        private val parameters: Parameters,
        val key: SLHDSAPrivateKeyParameters,
        private val publicKey: SLHDSA.PublicKey = SlhDsaPublicKey(
            parameters,
            SLHDSAPublicKeyParameters(parameters.parameters, key.encodedPublicKey)
        ),
    ) : SLHDSA.PrivateKey {
        override fun getPublicKeyBlocking(): SLHDSA.PublicKey = publicKey

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator {
            val sign = { prefix: ByteArray, message: ByteArray ->
                // FIPS 205, Algorithm 19/23: `opt_rand` is random for hedged signing, or `PK.seed` for deterministic signing
                val optRand = if (deterministic) key.publicSeed else ByteArray(key.parameters.n).also(secureRandom::nextBytes)
                SLHDSAEngine.internalGenerateSignature(
                    key.parameters, key.seed, key.prf, key.publicSeed, key.root, prefix, message, optRand
                )
            }
            return when (preHashDigest) {
                null -> {
                    val prefix = pureMessagePrefix(context)
                    BcSignatureGenerator { AccumulatingSignFunction { sign(prefix, it) } }
                }
                else -> {
                    val prefix = preHashMessagePrefix(context, preHashDigest)
                    BcSignatureGenerator {
                        val digest = preHashDigest.bcDigest()
                        BcSignFunction(
                            update = digest::update,
                            sign = { sign(prefix, digest.finish()) },
                            reset = digest::reset
                        )
                    }
                }
            }
        }

        override fun encodeToByteArrayBlocking(format: SLHDSA.PrivateKey.Format): ByteArray = when (format) {
            SLHDSA.PrivateKey.Format.RAW -> key.encoded
            SLHDSA.PrivateKey.Format.DER -> encodeDer()
            SLHDSA.PrivateKey.Format.PEM -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray = wrapPrivateKeyInfo(0, PqcAlgorithmIdentifier(parameters.oid), key.encoded)
    }

    // FIPS 205, Algorithm 22: M' = 0 || len(ctx) || ctx || M
    private fun pureMessagePrefix(context: ByteArray): ByteArray {
        validateSignatureContext(context)
        return byteArrayOf(0, context.size.toByte()) + context
    }
}

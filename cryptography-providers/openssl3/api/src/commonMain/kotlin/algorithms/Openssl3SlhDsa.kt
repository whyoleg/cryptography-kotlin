/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.openssl3.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.openssl3.internal.*
import dev.whyoleg.cryptography.providers.openssl3.internal.cinterop.*
import dev.whyoleg.cryptography.providers.openssl3.materials.*
import dev.whyoleg.cryptography.providers.openssl3.operations.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.cinterop.*
import kotlin.experimental.*
import kotlin.native.ref.*

internal object Openssl3SlhDsa : SLHDSA {
    override fun publicKeyDecoder(parameterSet: SLHDSA.ParameterSet): Decoder<SLHDSA.PublicKey.Format, SLHDSA.PublicKey> =
        PublicKeyDecoder(resolve(parameterSet))

    override fun privateKeyDecoder(parameterSet: SLHDSA.ParameterSet): Decoder<SLHDSA.PrivateKey.Format, SLHDSA.PrivateKey> =
        PrivateKeyDecoder(resolve(parameterSet))

    override fun keyPairGenerator(parameterSet: SLHDSA.ParameterSet): KeyGenerator<SLHDSA.KeyPair> =
        KeyPairGenerator(resolve(parameterSet))

    private class Parameters(
        // OpenSSL algorithm name is the same as the parameter set name
        val algorithm: String,
        val oid: ObjectIdentifier,
    )

    private fun resolve(parameterSet: SLHDSA.ParameterSet): Parameters = Parameters(
        algorithm = parameterSet.name,
        oid = when (parameterSet) {
            SLHDSA.ParameterSet.SHA2_128s  -> ObjectIdentifier.SLHDSA_SHA2_128s
            SLHDSA.ParameterSet.SHA2_128f  -> ObjectIdentifier.SLHDSA_SHA2_128f
            SLHDSA.ParameterSet.SHA2_192s  -> ObjectIdentifier.SLHDSA_SHA2_192s
            SLHDSA.ParameterSet.SHA2_192f  -> ObjectIdentifier.SLHDSA_SHA2_192f
            SLHDSA.ParameterSet.SHA2_256s  -> ObjectIdentifier.SLHDSA_SHA2_256s
            SLHDSA.ParameterSet.SHA2_256f  -> ObjectIdentifier.SLHDSA_SHA2_256f
            SLHDSA.ParameterSet.SHAKE_128s -> ObjectIdentifier.SLHDSA_SHAKE_128s
            SLHDSA.ParameterSet.SHAKE_128f -> ObjectIdentifier.SLHDSA_SHAKE_128f
            SLHDSA.ParameterSet.SHAKE_192s -> ObjectIdentifier.SLHDSA_SHAKE_192s
            SLHDSA.ParameterSet.SHAKE_192f -> ObjectIdentifier.SLHDSA_SHAKE_192f
            SLHDSA.ParameterSet.SHAKE_256s -> ObjectIdentifier.SLHDSA_SHAKE_256s
            SLHDSA.ParameterSet.SHAKE_256f -> ObjectIdentifier.SLHDSA_SHAKE_256f
            else                           -> throw IllegalArgumentException("Unsupported SLH-DSA parameter set: $parameterSet")
        }
    )

    private class PublicKeyDecoder(
        private val parameters: Parameters,
    ) : Decoder<SLHDSA.PublicKey.Format, SLHDSA.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: SLHDSA.PublicKey.Format, bytes: ByteArray): SLHDSA.PublicKey = when (format) {
            SLHDSA.PublicKey.Format.RAW -> decodeRaw(bytes)
            SLHDSA.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameters.oid, bytes))
            SLHDSA.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameters.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): SLHDSA.PublicKey =
            SlhDsaPublicKey(parameters, pqcDecodeRawPublicKey(parameters.algorithm, bytes))
    }

    private class PrivateKeyDecoder(
        private val parameters: Parameters,
    ) : Decoder<SLHDSA.PrivateKey.Format, SLHDSA.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: SLHDSA.PrivateKey.Format, bytes: ByteArray): SLHDSA.PrivateKey = when (format) {
            SLHDSA.PrivateKey.Format.RAW -> decodeRaw(bytes)
            SLHDSA.PrivateKey.Format.DER -> decodeRaw(unwrapPrivateKeyInfo(parameters.oid, bytes))
            SLHDSA.PrivateKey.Format.PEM -> decodeRaw(unwrapPrivateKeyInfo(parameters.oid, unwrapPem(PemLabel.PrivateKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): SLHDSA.PrivateKey =
            SlhDsaPrivateKey(parameters, pqcDecodeRawPrivateKey(parameters.algorithm, bytes))
    }

    private class KeyPairGenerator(
        private val parameters: Parameters,
    ) : KeyGenerator<SLHDSA.KeyPair> {
        override fun generateKeyBlocking(): SLHDSA.KeyPair {
            val key = pqcGenerateKey(parameters.algorithm, null)
            val publicKey = SlhDsaPublicKey(parameters, key.upRef())
            return SlhDsaKeyPair(publicKey, SlhDsaPrivateKey(parameters, key, publicKey))
        }
    }

    private class SlhDsaKeyPair(
        override val publicKey: SLHDSA.PublicKey,
        override val privateKey: SLHDSA.PrivateKey,
    ) : SLHDSA.KeyPair

    private class SlhDsaPublicKey(
        private val parameters: Parameters,
        val key: CPointer<EVP_PKEY>,
    ) : SLHDSA.PublicKey {
        @OptIn(ExperimentalNativeApi::class)
        private val cleaner = key.cleaner()

        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier = Openssl3PqcSignatureVerifier(key, context, preHashDigest)

        override fun encodeToByteArrayBlocking(format: SLHDSA.PublicKey.Format): ByteArray = when (format) {
            SLHDSA.PublicKey.Format.RAW -> encodeRawPublicKey(key)
            SLHDSA.PublicKey.Format.DER -> encodeDer()
            SLHDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameters.oid), encodeRawPublicKey(key))
    }

    private class SlhDsaPrivateKey(
        private val parameters: Parameters,
        val key: CPointer<EVP_PKEY>,
        private var publicKey: SLHDSA.PublicKey? = null,
    ) : SLHDSA.PrivateKey {
        @OptIn(ExperimentalNativeApi::class)
        private val cleaner = key.cleaner()

        override fun getPublicKeyBlocking(): SLHDSA.PublicKey {
            if (publicKey == null) publicKey = SlhDsaPublicKey(parameters, key.upRef())
            return publicKey!!
        }

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator = Openssl3PqcSignatureGenerator(key, context, preHashDigest, deterministic)

        override fun encodeToByteArrayBlocking(format: SLHDSA.PrivateKey.Format): ByteArray = when (format) {
            SLHDSA.PrivateKey.Format.RAW -> encodeRawPrivateKey(key)
            SLHDSA.PrivateKey.Format.DER -> encodeDer()
            SLHDSA.PrivateKey.Format.PEM -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            wrapPrivateKeyInfo(0, PqcAlgorithmIdentifier(parameters.oid), encodeRawPrivateKey(key))
    }
}

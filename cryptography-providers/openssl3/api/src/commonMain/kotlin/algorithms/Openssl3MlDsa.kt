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

internal object Openssl3MlDsa : MLDSA {
    override fun publicKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> =
        PublicKeyDecoder(parameterSet)

    override fun privateKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> =
        PrivateKeyDecoder(parameterSet)

    override fun keyPairGenerator(parameterSet: MLDSA.ParameterSet): KeyGenerator<MLDSA.KeyPair> =
        KeyPairGenerator(parameterSet)

    private val MLDSA.ParameterSet.algorithm: String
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

    private const val SEED_SIZE = 32

    private class PublicKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PublicKey.Format, bytes: ByteArray): MLDSA.PublicKey = when (format) {
            MLDSA.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLDSA.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLDSA.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private fun decodeRaw(bytes: ByteArray): MLDSA.PublicKey =
            MlDsaPublicKey(parameterSet, pqcDecodeRawPublicKey(parameterSet.algorithm, bytes))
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
            require(bytes.size == SEED_SIZE) { "Invalid ML-DSA seed size: expected $SEED_SIZE bytes, but was ${bytes.size}" }
            return MlDsaPrivateKey(parameterSet, pqcGenerateKey(parameterSet.algorithm, bytes))
        }

        private fun decodeExpanded(bytes: ByteArray): MlDsaPrivateKey {
            require(bytes.size != SEED_SIZE) { "Invalid ML-DSA expanded private key size" }
            return MlDsaPrivateKey(parameterSet, pqcDecodeRawPrivateKey(parameterSet.algorithm, bytes))
        }

        private fun decodeDer(bytes: ByteArray): MLDSA.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val seed = privateKey.seed ?: return decodeExpanded(privateKey.expandedKey!!)
            val key = decodeSeed(seed)
            if (privateKey.expandedKey != null) {
                require(encodeRawPrivateKey(key.key).contentEquals(privateKey.expandedKey)) {
                    "ML-DSA seed doesn't match expanded private key"
                }
            }
            return key
        }
    }

    private class KeyPairGenerator(
        private val parameterSet: MLDSA.ParameterSet,
    ) : KeyGenerator<MLDSA.KeyPair> {
        override fun generateKeyBlocking(): MLDSA.KeyPair {
            val key = pqcGenerateKey(parameterSet.algorithm, null)
            val publicKey = MlDsaPublicKey(parameterSet, key.upRef())
            return MlDsaKeyPair(publicKey, MlDsaPrivateKey(parameterSet, key, publicKey))
        }
    }

    private class MlDsaKeyPair(
        override val publicKey: MLDSA.PublicKey,
        override val privateKey: MLDSA.PrivateKey,
    ) : MLDSA.KeyPair

    private class MlDsaPublicKey(
        private val parameterSet: MLDSA.ParameterSet,
        val key: CPointer<EVP_PKEY>,
    ) : MLDSA.PublicKey {
        @OptIn(ExperimentalNativeApi::class)
        private val cleaner = key.cleaner()

        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier = Openssl3PqcSignatureVerifier(key, context, preHashDigest)

        override fun encodeToByteArrayBlocking(format: MLDSA.PublicKey.Format): ByteArray = when (format) {
            MLDSA.PublicKey.Format.RAW -> encodeRawPublicKey(key)
            MLDSA.PublicKey.Format.DER -> encodeDer()
            MLDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), encodeRawPublicKey(key))
    }

    private class MlDsaPrivateKey(
        private val parameterSet: MLDSA.ParameterSet,
        val key: CPointer<EVP_PKEY>,
        private var publicKey: MLDSA.PublicKey? = null,
    ) : MLDSA.PrivateKey {
        @OptIn(ExperimentalNativeApi::class)
        private val cleaner = key.cleaner()

        override fun getPublicKeyBlocking(): MLDSA.PublicKey {
            if (publicKey == null) publicKey = MlDsaPublicKey(parameterSet, key.upRef())
            return publicKey!!
        }

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator = Openssl3PqcSignatureGenerator(key, context, preHashDigest, deterministic)

        override fun encodeToByteArrayBlocking(format: MLDSA.PrivateKey.Format): ByteArray = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> checkNotNull(pqcGetSeed(key, SEED_SIZE)) { "ML-DSA private key seed is not available" }
            MLDSA.PrivateKey.Format.RAW.Expanded -> encodeRawPrivateKey(key)
            MLDSA.PrivateKey.Format.DER          -> encodeDer()
            MLDSA.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            encodeLatticePrivateKeyInfo(parameterSet.oid, pqcGetSeed(key, SEED_SIZE), encodeRawPrivateKey(key))
    }
}

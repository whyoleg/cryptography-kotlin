/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.webcrypto.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.base.algorithms.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.webcrypto.internal.*
import dev.whyoleg.cryptography.providers.webcrypto.operations.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*

// https://wicg.github.io/webcrypto-modern-algos/#ml-dsa
// WebCrypto supports only pure hedged ML-DSA with optional context
internal object WebCryptoMlDsa : MLDSA {
    private val publicKeyUsages = arrayOf("verify")
    private val privateKeyUsages = arrayOf("sign")

    // implementations might not support all parameter sets (e.g., Chromium doesn't support ML-KEM-512),
    // so the algorithm is registered if the most commonly used parameter set is supported,
    // and other parameter sets are checked separately
    val isSupported: Boolean by lazy { subtleCryptoSupports("generateKey", "ML-DSA-65") }

    override fun publicKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> =
        PublicKeyDecoder(parameterSet.checkSupported())

    override fun privateKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> =
        PrivateKeyDecoder(parameterSet.checkSupported())

    override fun keyPairGenerator(parameterSet: MLDSA.ParameterSet): KeyGenerator<MLDSA.KeyPair> =
        KeyPairGenerator(parameterSet.checkSupported())

    private fun MLDSA.ParameterSet.checkSupported(): MLDSA.ParameterSet {
        check(subtleCryptoSupports("generateKey", algorithmName)) { "$algorithmName is not supported by the WebCrypto implementation" }
        return this
    }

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

    private class PublicKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> {
        override suspend fun decodeFromByteArray(format: MLDSA.PublicKey.Format, bytes: ByteArray): MLDSA.PublicKey = when (format) {
            MLDSA.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLDSA.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLDSA.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private suspend fun decodeRaw(bytes: ByteArray): MLDSA.PublicKey = MlDsaPublicKey(
            parameterSet = parameterSet,
            key = WebCrypto.importKey("raw-public", bytes, Algorithm(parameterSet.algorithmName), true, publicKeyUsages)
        )

        override fun decodeFromByteArrayBlocking(format: MLDSA.PublicKey.Format, bytes: ByteArray): MLDSA.PublicKey = nonBlocking()
    }

    private class PrivateKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
    ) : Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> {
        override suspend fun decodeFromByteArray(format: MLDSA.PrivateKey.Format, bytes: ByteArray): MLDSA.PrivateKey = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLDSA.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLDSA.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLDSA.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private suspend fun decodeSeed(bytes: ByteArray): MlDsaPrivateKey = MlDsaPrivateKey(
            parameterSet = parameterSet,
            key = WebCrypto.importKey("raw-seed", bytes, Algorithm(parameterSet.algorithmName), true, privateKeyUsages),
            publicKey = null
        )

        private suspend fun decodeDer(bytes: ByteArray): MLDSA.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val key = decodeSeed(privateKey.seed ?: expandedKeyNotSupported())
            val expandedKey = privateKey.expandedKey ?: return key
            // WebCrypto doesn't allow getting the expanded key from the seed,
            // so we check that `rho`, which is a prefix of both public and expanded private keys, matches
            val publicKey = key.getPublicKey().encodeToByteArray(MLDSA.PublicKey.Format.RAW)
            require(expandedKey.size > RHO_SIZE && publicKey.copyOf(RHO_SIZE).contentEquals(expandedKey.copyOf(RHO_SIZE))) {
                "ML-DSA seed doesn't match expanded private key"
            }
            return key
        }

        override fun decodeFromByteArrayBlocking(format: MLDSA.PrivateKey.Format, bytes: ByteArray): MLDSA.PrivateKey = nonBlocking()
    }

    private class KeyPairGenerator(
        private val parameterSet: MLDSA.ParameterSet,
    ) : KeyGenerator<MLDSA.KeyPair> {
        override suspend fun generateKey(): MLDSA.KeyPair {
            val keyPair = WebCrypto.generateKeyPair(
                algorithm = Algorithm(parameterSet.algorithmName),
                extractable = true,
                keyUsages = publicKeyUsages + privateKeyUsages
            )
            val publicKey = MlDsaPublicKey(parameterSet, keyPair.publicKey)
            return MlDsaKeyPair(publicKey, MlDsaPrivateKey(parameterSet, keyPair.privateKey, publicKey))
        }

        override fun generateKeyBlocking(): MLDSA.KeyPair = nonBlocking()
    }

    private class MlDsaKeyPair(
        override val publicKey: MLDSA.PublicKey,
        override val privateKey: MLDSA.PrivateKey,
    ) : MLDSA.KeyPair

    private class MlDsaPublicKey(
        private val parameterSet: MLDSA.ParameterSet,
        private val key: CryptoKey,
    ) : MLDSA.PublicKey {
        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier {
            validateSignatureOptions(context, preHashDigest)
            return WebCryptoSignatureVerifier(MlDsaSignatureAlgorithm(parameterSet.algorithmName, context.copyOf()), key)
        }

        override suspend fun encodeToByteArray(format: MLDSA.PublicKey.Format): ByteArray = when (format) {
            MLDSA.PublicKey.Format.RAW -> encodeRaw()
            MLDSA.PublicKey.Format.DER -> encodeDer()
            MLDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private suspend fun encodeRaw(): ByteArray = WebCrypto.exportKey("raw-public", key)

        private suspend fun encodeDer(): ByteArray = wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), encodeRaw())

        override fun encodeToByteArrayBlocking(format: MLDSA.PublicKey.Format): ByteArray = nonBlocking()
    }

    private class MlDsaPrivateKey(
        private val parameterSet: MLDSA.ParameterSet,
        private val key: CryptoKey,
        private var publicKey: MLDSA.PublicKey?,
    ) : MLDSA.PrivateKey {
        override suspend fun getPublicKey(): MLDSA.PublicKey {
            if (publicKey == null) {
                publicKey = MlDsaPublicKey(parameterSet, WebCrypto.getPublicKey(key, publicKeyUsages))
            }
            return publicKey!!
        }

        override fun getPublicKeyBlocking(): MLDSA.PublicKey = nonBlocking()

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator {
            validateSignatureOptions(context, preHashDigest)
            if (deterministic) error("Deterministic ML-DSA signing is not supported by WebCrypto provider")
            return WebCryptoSignatureGenerator(MlDsaSignatureAlgorithm(parameterSet.algorithmName, context.copyOf()), key)
        }

        override suspend fun encodeToByteArray(format: MLDSA.PrivateKey.Format): ByteArray = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> encodeSeed()
            MLDSA.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLDSA.PrivateKey.Format.DER          -> encodeDer()
            MLDSA.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private suspend fun encodeSeed(): ByteArray = WebCrypto.exportKey("raw-seed", key)

        private suspend fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, encodeSeed(), null)

        override fun encodeToByteArrayBlocking(format: MLDSA.PrivateKey.Format): ByteArray = nonBlocking()
    }

    private fun validateSignatureOptions(context: ByteArray, preHashDigest: CryptographyAlgorithmId<Digest>?) {
        validateSignatureContext(context)
        if (preHashDigest != null) error("HashML-DSA (pre-hash) is not supported by WebCrypto provider")
    }

    private fun expandedKeyNotSupported(): Nothing =
        error("ML-DSA expanded private key is not supported by WebCrypto provider")

    private const val RHO_SIZE = 32
}

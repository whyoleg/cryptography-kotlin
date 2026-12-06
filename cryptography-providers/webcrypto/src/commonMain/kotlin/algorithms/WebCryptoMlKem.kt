/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.webcrypto.algorithms

import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.webcrypto.internal.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.io.bytestring.*

// https://wicg.github.io/webcrypto-modern-algos/#ml-kem
internal object WebCryptoMlKem : MLKEM {
    private val publicKeyUsages = arrayOf("encapsulateBits")
    private val privateKeyUsages = arrayOf("decapsulateBits")

    // implementations might not support all parameter sets (e.g., Chromium doesn't support ML-KEM-512),
    // so the algorithm is registered if the most commonly used parameter set is supported,
    // and other parameter sets are checked separately
    val isSupported: Boolean by lazy { subtleCryptoSupports("generateKey", "ML-KEM-768") }

    override fun publicKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> =
        PublicKeyDecoder(parameterSet.checkSupported())

    override fun privateKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> =
        PrivateKeyDecoder(parameterSet.checkSupported())

    override fun keyPairGenerator(parameterSet: MLKEM.ParameterSet): KeyGenerator<MLKEM.KeyPair> =
        KeyPairGenerator(parameterSet.checkSupported())

    private fun MLKEM.ParameterSet.checkSupported(): MLKEM.ParameterSet {
        check(subtleCryptoSupports("generateKey", algorithmName)) { "$algorithmName is not supported by the WebCrypto implementation" }
        return this
    }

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

    private class PublicKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
    ) : Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> {
        override suspend fun decodeFromByteArray(format: MLKEM.PublicKey.Format, bytes: ByteArray): MLKEM.PublicKey = when (format) {
            MLKEM.PublicKey.Format.RAW -> decodeRaw(bytes)
            MLKEM.PublicKey.Format.DER -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes))
            MLKEM.PublicKey.Format.PEM -> decodeRaw(unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes)))
        }

        private suspend fun decodeRaw(bytes: ByteArray): MLKEM.PublicKey = MlKemPublicKey(
            parameterSet = parameterSet,
            key = WebCrypto.importKey("raw-public", bytes, Algorithm(parameterSet.algorithmName), true, publicKeyUsages)
        )

        override fun decodeFromByteArrayBlocking(format: MLKEM.PublicKey.Format, bytes: ByteArray): MLKEM.PublicKey = nonBlocking()
    }

    private class PrivateKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
    ) : Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> {
        override suspend fun decodeFromByteArray(format: MLKEM.PrivateKey.Format, bytes: ByteArray): MLKEM.PrivateKey = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLKEM.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLKEM.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLKEM.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private suspend fun decodeSeed(bytes: ByteArray): MlKemPrivateKey = MlKemPrivateKey(
            parameterSet = parameterSet,
            key = WebCrypto.importKey("raw-seed", bytes, Algorithm(parameterSet.algorithmName), true, privateKeyUsages),
            publicKey = null
        )

        private suspend fun decodeDer(bytes: ByteArray): MLKEM.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val key = decodeSeed(privateKey.seed ?: expandedKeyNotSupported())
            val expandedKey = privateKey.expandedKey ?: return key
            // WebCrypto doesn't allow getting the expanded key from the seed, so we check that public keys match
            // FIPS 203: dk = dk_PKE (384 * k) || ek (384 * k + 32) || H(ek) (32) || z (32)
            val publicKeyStart = 384 * parameterSet.k
            val publicKey = key.getPublicKey().encodeToByteArray(MLKEM.PublicKey.Format.RAW)
            require(
                expandedKey.size == publicKeyStart + publicKey.size + 64 &&
                        publicKey.contentEquals(expandedKey.copyOfRange(publicKeyStart, publicKeyStart + publicKey.size))
            ) { "ML-KEM seed doesn't match expanded private key" }
            return key
        }

        override fun decodeFromByteArrayBlocking(format: MLKEM.PrivateKey.Format, bytes: ByteArray): MLKEM.PrivateKey = nonBlocking()
    }

    private class KeyPairGenerator(
        private val parameterSet: MLKEM.ParameterSet,
    ) : KeyGenerator<MLKEM.KeyPair> {
        override suspend fun generateKey(): MLKEM.KeyPair {
            val keyPair = WebCrypto.generateKeyPair(
                algorithm = Algorithm(parameterSet.algorithmName),
                extractable = true,
                keyUsages = publicKeyUsages + privateKeyUsages
            )
            val publicKey = MlKemPublicKey(parameterSet, keyPair.publicKey)
            return MlKemKeyPair(publicKey, MlKemPrivateKey(parameterSet, keyPair.privateKey, publicKey))
        }

        override fun generateKeyBlocking(): MLKEM.KeyPair = nonBlocking()
    }

    private class MlKemKeyPair(
        override val publicKey: MLKEM.PublicKey,
        override val privateKey: MLKEM.PrivateKey,
    ) : MLKEM.KeyPair

    private class MlKemPublicKey(
        private val parameterSet: MLKEM.ParameterSet,
        private val key: CryptoKey,
    ) : MLKEM.PublicKey {
        override fun keyEncapsulator(): KeyEncapsulator = object : KeyEncapsulator {
            override suspend fun encapsulate(): KeyEncapsulationResult {
                val (sharedSecret, ciphertext) = WebCrypto.encapsulateBits(key.algorithm, key)
                return KeyEncapsulationResult(
                    sharedSecret = ByteString(sharedSecret),
                    ciphertext = ByteString(ciphertext)
                )
            }

            override fun encapsulateBlocking(): KeyEncapsulationResult = nonBlocking()
        }

        override suspend fun encodeToByteArray(format: MLKEM.PublicKey.Format): ByteArray = when (format) {
            MLKEM.PublicKey.Format.RAW -> encodeRaw()
            MLKEM.PublicKey.Format.DER -> encodeDer()
            MLKEM.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private suspend fun encodeRaw(): ByteArray = WebCrypto.exportKey("raw-public", key)

        private suspend fun encodeDer(): ByteArray = wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), encodeRaw())

        override fun encodeToByteArrayBlocking(format: MLKEM.PublicKey.Format): ByteArray = nonBlocking()
    }

    private class MlKemPrivateKey(
        private val parameterSet: MLKEM.ParameterSet,
        private val key: CryptoKey,
        private var publicKey: MLKEM.PublicKey?,
    ) : MLKEM.PrivateKey {
        override suspend fun getPublicKey(): MLKEM.PublicKey {
            if (publicKey == null) {
                publicKey = MlKemPublicKey(parameterSet, WebCrypto.getPublicKey(key, publicKeyUsages))
            }
            return publicKey!!
        }

        override fun getPublicKeyBlocking(): MLKEM.PublicKey = nonBlocking()

        override fun keyDecapsulator(): KeyDecapsulator = object : KeyDecapsulator {
            override suspend fun decapsulateToByteArray(ciphertext: ByteArray): ByteArray =
                WebCrypto.decapsulateBits(key.algorithm, key, ciphertext)

            override fun decapsulateToByteArrayBlocking(ciphertext: ByteArray): ByteArray = nonBlocking()
        }

        override suspend fun encodeToByteArray(format: MLKEM.PrivateKey.Format): ByteArray = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> encodeSeed()
            MLKEM.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLKEM.PrivateKey.Format.DER          -> encodeDer()
            MLKEM.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private suspend fun encodeSeed(): ByteArray = WebCrypto.exportKey("raw-seed", key)

        private suspend fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, encodeSeed(), null)

        override fun encodeToByteArrayBlocking(format: MLKEM.PrivateKey.Format): ByteArray = nonBlocking()
    }

    private fun expandedKeyNotSupported(): Nothing =
        error("ML-KEM expanded private key is not supported by WebCrypto provider")
}

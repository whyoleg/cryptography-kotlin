/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.openssl3.algorithms

import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.openssl3.internal.*
import dev.whyoleg.cryptography.providers.openssl3.internal.cinterop.*
import dev.whyoleg.cryptography.providers.openssl3.materials.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.cinterop.*
import kotlinx.io.bytestring.*
import kotlin.experimental.*
import kotlin.native.ref.*

internal object Openssl3MlKem : MLKEM {
    override fun publicKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> =
        PublicKeyDecoder(parameterSet)

    override fun privateKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> =
        PrivateKeyDecoder(parameterSet)

    override fun keyPairGenerator(parameterSet: MLKEM.ParameterSet): KeyGenerator<MLKEM.KeyPair> =
        KeyPairGenerator(parameterSet)

    private val MLKEM.ParameterSet.algorithm: String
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
            MlKemPublicKey(parameterSet, pqcDecodeRawPublicKey(parameterSet.algorithm, bytes))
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

        private fun decodeSeed(bytes: ByteArray): MlKemPrivateKey {
            require(bytes.size == SEED_SIZE) { "Invalid ML-KEM seed size: expected $SEED_SIZE bytes, but was ${bytes.size}" }
            return MlKemPrivateKey(parameterSet, pqcGenerateKey(parameterSet.algorithm, bytes))
        }

        private fun decodeExpanded(bytes: ByteArray): MlKemPrivateKey {
            require(bytes.size != SEED_SIZE) { "Invalid ML-KEM expanded private key size" }
            return MlKemPrivateKey(parameterSet, pqcDecodeRawPrivateKey(parameterSet.algorithm, bytes))
        }

        private fun decodeDer(bytes: ByteArray): MLKEM.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val seed = privateKey.seed ?: return decodeExpanded(privateKey.expandedKey!!)
            val key = decodeSeed(seed)
            if (privateKey.expandedKey != null) {
                require(encodeRawPrivateKey(key.key).contentEquals(privateKey.expandedKey)) {
                    "ML-KEM seed doesn't match expanded private key"
                }
            }
            return key
        }
    }

    private class KeyPairGenerator(
        private val parameterSet: MLKEM.ParameterSet,
    ) : KeyGenerator<MLKEM.KeyPair> {
        override fun generateKeyBlocking(): MLKEM.KeyPair {
            val key = pqcGenerateKey(parameterSet.algorithm, null)
            val publicKey = MlKemPublicKey(parameterSet, key.upRef())
            return MlKemKeyPair(publicKey, MlKemPrivateKey(parameterSet, key, publicKey))
        }
    }

    private class MlKemKeyPair(
        override val publicKey: MLKEM.PublicKey,
        override val privateKey: MLKEM.PrivateKey,
    ) : MLKEM.KeyPair

    private class MlKemPublicKey(
        private val parameterSet: MLKEM.ParameterSet,
        val key: CPointer<EVP_PKEY>,
    ) : MLKEM.PublicKey {
        @OptIn(ExperimentalNativeApi::class)
        private val cleaner = key.cleaner()

        override fun keyEncapsulator(): KeyEncapsulator = object : KeyEncapsulator {
            override fun encapsulateBlocking(): KeyEncapsulationResult {
                val (sharedSecret, ciphertext) = pqcEncapsulate(key)
                return KeyEncapsulationResult(ByteString(sharedSecret), ByteString(ciphertext))
            }
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PublicKey.Format): ByteArray = when (format) {
            MLKEM.PublicKey.Format.RAW -> encodeRawPublicKey(key)
            MLKEM.PublicKey.Format.DER -> encodeDer()
            MLKEM.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), encodeRawPublicKey(key))
    }

    private class MlKemPrivateKey(
        private val parameterSet: MLKEM.ParameterSet,
        val key: CPointer<EVP_PKEY>,
        private var publicKey: MLKEM.PublicKey? = null,
    ) : MLKEM.PrivateKey {
        @OptIn(ExperimentalNativeApi::class)
        private val cleaner = key.cleaner()

        override fun getPublicKeyBlocking(): MLKEM.PublicKey {
            if (publicKey == null) publicKey = MlKemPublicKey(parameterSet, key.upRef())
            return publicKey!!
        }

        override fun keyDecapsulator(): KeyDecapsulator = object : KeyDecapsulator {
            override fun decapsulateToByteArrayBlocking(ciphertext: ByteArray): ByteArray = pqcDecapsulate(key, ciphertext)
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PrivateKey.Format): ByteArray = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> checkNotNull(pqcGetSeed(key, SEED_SIZE)) { "ML-KEM private key seed is not available" }
            MLKEM.PrivateKey.Format.RAW.Expanded -> encodeRawPrivateKey(key)
            MLKEM.PrivateKey.Format.DER          -> encodeDer()
            MLKEM.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeDer(): ByteArray =
            encodeLatticePrivateKeyInfo(parameterSet.oid, pqcGetSeed(key, SEED_SIZE), encodeRawPrivateKey(key))
    }
}

/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.cryptokit.algorithms

import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.cryptokit.internal.*
import dev.whyoleg.cryptography.providers.cryptokit.internal.swift.DwcCryptoKitInterop.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.cinterop.*
import kotlinx.io.bytestring.*

// available since iOS 26.0, macOS 26.0, tvOS 26.0 and watchOS 26.0
// CryptoKit supports only ML-KEM-768 and ML-KEM-1024 and doesn't support expanded private keys
@OptIn(UnsafeNumber::class)
internal object CryptoKitMlKem : MLKEM {
    override fun publicKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> =
        PublicKeyDecoder(parameterSet, parameterSet.swiftParameterSet())

    override fun privateKeyDecoder(parameterSet: MLKEM.ParameterSet): Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> =
        PrivateKeyDecoder(parameterSet, parameterSet.swiftParameterSet())

    override fun keyPairGenerator(parameterSet: MLKEM.ParameterSet): KeyGenerator<MLKEM.KeyPair> =
        KeyPairGenerator(parameterSet, parameterSet.swiftParameterSet())

    private fun MLKEM.ParameterSet.swiftParameterSet(): DwcMlKemParameterSet = when (this) {
        MLKEM.ParameterSet.MLKEM768  -> DwcMlKemParameterSetMlkem768
        MLKEM.ParameterSet.MLKEM1024 -> DwcMlKemParameterSetMlkem1024
        MLKEM.ParameterSet.MLKEM512  -> error("CryptoKit supports ML-KEM-768 and ML-KEM-1024 only")
    }

    private val MLKEM.ParameterSet.oid: ObjectIdentifier
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> ObjectIdentifier.MLKEM512
            MLKEM.ParameterSet.MLKEM768  -> ObjectIdentifier.MLKEM768
            MLKEM.ParameterSet.MLKEM1024 -> ObjectIdentifier.MLKEM1024
        }

    // CryptoKit crashes instead of throwing an error on invalid input sizes, so they are checked before calling it
    private val MLKEM.ParameterSet.publicKeySize: Int
        get() = 384 * k + 32

    private val MLKEM.ParameterSet.ciphertextSize: Int
        get() = when (this) {
            MLKEM.ParameterSet.MLKEM512  -> 768
            MLKEM.ParameterSet.MLKEM768  -> 1088
            MLKEM.ParameterSet.MLKEM1024 -> 1568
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
        private val swiftParameterSet: DwcMlKemParameterSet,
    ) : Decoder<MLKEM.PublicKey.Format, MLKEM.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLKEM.PublicKey.Format, bytes: ByteArray): MLKEM.PublicKey {
            val raw = when (format) {
                MLKEM.PublicKey.Format.RAW -> bytes
                MLKEM.PublicKey.Format.DER -> unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes)
                MLKEM.PublicKey.Format.PEM -> unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes))
            }
            require(raw.size == parameterSet.publicKeySize) {
                "Invalid ML-KEM public key size: ${raw.size}, expected ${parameterSet.publicKeySize}"
            }
            return MlKemPublicKey(parameterSet, swiftTry { error ->
                raw.useNSData { DwcMlKemPublicKey.decodeRawWithParameterSet(swiftParameterSet, it, error) }
            })
        }
    }

    private class PrivateKeyDecoder(
        private val parameterSet: MLKEM.ParameterSet,
        private val swiftParameterSet: DwcMlKemParameterSet,
    ) : Decoder<MLKEM.PrivateKey.Format, MLKEM.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: MLKEM.PrivateKey.Format, bytes: ByteArray): MLKEM.PrivateKey = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLKEM.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLKEM.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLKEM.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private fun decodeSeed(bytes: ByteArray): MlKemPrivateKey {
            require(bytes.size == SEED_SIZE) { "Invalid ML-KEM seed size: ${bytes.size}, expected $SEED_SIZE" }
            return MlKemPrivateKey(parameterSet, swiftTry { error ->
                bytes.useNSData { DwcMlKemPrivateKey.decodeSeedWithParameterSet(swiftParameterSet, it, error) }
            })
        }

        private fun decodeDer(bytes: ByteArray): MLKEM.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val key = decodeSeed(privateKey.seed ?: expandedKeyNotSupported())
            val expandedKey = privateKey.expandedKey ?: return key
            // CryptoKit doesn't allow getting the expanded key from the seed, so we check that public keys match
            // FIPS 203: dk = dk_PKE (384 * k) || ek (384 * k + 32) || H(ek) (32) || z (32)
            val publicKeyStart = 384 * parameterSet.k
            val publicKey = key.getPublicKeyBlocking().encodeToByteArrayBlocking(MLKEM.PublicKey.Format.RAW)
            require(
                expandedKey.size == publicKeyStart + publicKey.size + 64 &&
                        publicKey.contentEquals(expandedKey.copyOfRange(publicKeyStart, publicKeyStart + publicKey.size))
            ) { "ML-KEM seed doesn't match expanded private key" }
            return key
        }
    }

    private class KeyPairGenerator(
        private val parameterSet: MLKEM.ParameterSet,
        private val swiftParameterSet: DwcMlKemParameterSet,
    ) : KeyGenerator<MLKEM.KeyPair> {
        override fun generateKeyBlocking(): MLKEM.KeyPair {
            val privateKey = MlKemPrivateKey(parameterSet, swiftTry { error ->
                DwcMlKemPrivateKey.generateWithParameterSet(swiftParameterSet, error)
            })
            return MlKemKeyPair(privateKey.getPublicKeyBlocking(), privateKey)
        }
    }

    private class MlKemKeyPair(
        override val publicKey: MLKEM.PublicKey,
        override val privateKey: MLKEM.PrivateKey,
    ) : MLKEM.KeyPair

    private class MlKemPublicKey(
        private val parameterSet: MLKEM.ParameterSet,
        private val key: DwcMlKemPublicKey,
    ) : MLKEM.PublicKey, KeyEncapsulator {
        override fun keyEncapsulator(): KeyEncapsulator = this

        override fun encapsulateBlocking(): KeyEncapsulationResult {
            val result = swiftTry { error -> key.encapsulateAndReturnError(error) }
            return KeyEncapsulationResult(
                sharedSecret = ByteString(result.sharedSecret.toByteArray()),
                ciphertext = ByteString(result.ciphertext.toByteArray())
            )
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PublicKey.Format): ByteArray {
            val raw = key.rawRepresentation().toByteArray()
            return when (format) {
                MLKEM.PublicKey.Format.RAW -> raw
                MLKEM.PublicKey.Format.DER -> wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), raw)
                MLKEM.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), raw))
            }
        }
    }

    private class MlKemPrivateKey(
        private val parameterSet: MLKEM.ParameterSet,
        private val key: DwcMlKemPrivateKey,
    ) : MLKEM.PrivateKey, KeyDecapsulator {
        private val publicKey by lazy { MlKemPublicKey(parameterSet, key.publicKey()) }

        override fun getPublicKeyBlocking(): MLKEM.PublicKey = publicKey

        override fun keyDecapsulator(): KeyDecapsulator = this

        override fun decapsulateToByteArrayBlocking(ciphertext: ByteArray): ByteArray {
            require(ciphertext.size == parameterSet.ciphertextSize) {
                "Invalid ML-KEM ciphertext size: ${ciphertext.size}, expected ${parameterSet.ciphertextSize}"
            }
            return swiftTry { error ->
                ciphertext.useNSData { key.decapsulateWithCiphertext(it, error) }
            }.toByteArray()
        }

        override fun encodeToByteArrayBlocking(format: MLKEM.PrivateKey.Format): ByteArray = when (format) {
            MLKEM.PrivateKey.Format.RAW.Seed     -> encodeSeed()
            MLKEM.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLKEM.PrivateKey.Format.DER          -> encodeDer()
            MLKEM.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeSeed(): ByteArray = key.seedRepresentation().toByteArray()

        private fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, encodeSeed(), null)
    }

    private fun expandedKeyNotSupported(): Nothing =
        error("ML-KEM expanded private key is not supported by CryptoKit provider")

    private const val SEED_SIZE = 64
}

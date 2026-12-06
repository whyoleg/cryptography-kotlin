/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.cryptokit.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.base.algorithms.*
import dev.whyoleg.cryptography.providers.base.materials.*
import dev.whyoleg.cryptography.providers.base.operations.*
import dev.whyoleg.cryptography.providers.cryptokit.internal.*
import dev.whyoleg.cryptography.providers.cryptokit.internal.swift.DwcCryptoKitInterop.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.cinterop.*

// available since iOS 26.0, macOS 26.0, tvOS 26.0 and watchOS 26.0
// CryptoKit supports only ML-DSA-65 and ML-DSA-87 with pure hedged signing and doesn't support expanded private keys
@OptIn(UnsafeNumber::class)
internal object CryptoKitMlDsa : MLDSA {
    override fun publicKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> =
        PublicKeyDecoder(parameterSet, parameterSet.swiftParameterSet())

    override fun privateKeyDecoder(parameterSet: MLDSA.ParameterSet): Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> =
        PrivateKeyDecoder(parameterSet, parameterSet.swiftParameterSet())

    override fun keyPairGenerator(parameterSet: MLDSA.ParameterSet): KeyGenerator<MLDSA.KeyPair> =
        KeyPairGenerator(parameterSet, parameterSet.swiftParameterSet())

    private fun MLDSA.ParameterSet.swiftParameterSet(): DwcMlDsaParameterSet = when (this) {
        MLDSA.ParameterSet.MLDSA65 -> DwcMlDsaParameterSetMldsa65
        MLDSA.ParameterSet.MLDSA87 -> DwcMlDsaParameterSetMldsa87
        MLDSA.ParameterSet.MLDSA44 -> error("CryptoKit supports ML-DSA-65 and ML-DSA-87 only")
    }

    private val MLDSA.ParameterSet.oid: ObjectIdentifier
        get() = when (this) {
            MLDSA.ParameterSet.MLDSA44 -> ObjectIdentifier.MLDSA44
            MLDSA.ParameterSet.MLDSA65 -> ObjectIdentifier.MLDSA65
            MLDSA.ParameterSet.MLDSA87 -> ObjectIdentifier.MLDSA87
        }

    // CryptoKit crashes instead of throwing an error on invalid input sizes, so they are checked before calling it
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

    private class PublicKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
        private val swiftParameterSet: DwcMlDsaParameterSet,
    ) : Decoder<MLDSA.PublicKey.Format, MLDSA.PublicKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PublicKey.Format, bytes: ByteArray): MLDSA.PublicKey {
            val raw = when (format) {
                MLDSA.PublicKey.Format.RAW -> bytes
                MLDSA.PublicKey.Format.DER -> unwrapSubjectPublicKeyInfo(parameterSet.oid, bytes)
                MLDSA.PublicKey.Format.PEM -> unwrapSubjectPublicKeyInfo(parameterSet.oid, unwrapPem(PemLabel.PublicKey, bytes))
            }
            require(raw.size == parameterSet.publicKeySize) {
                "Invalid ML-DSA public key size: ${raw.size}, expected ${parameterSet.publicKeySize}"
            }
            return MlDsaPublicKey(parameterSet, swiftTry { error ->
                raw.useNSData { DwcMlDsaPublicKey.decodeRawWithParameterSet(swiftParameterSet, it, error) }
            })
        }
    }

    private class PrivateKeyDecoder(
        private val parameterSet: MLDSA.ParameterSet,
        private val swiftParameterSet: DwcMlDsaParameterSet,
    ) : Decoder<MLDSA.PrivateKey.Format, MLDSA.PrivateKey> {
        override fun decodeFromByteArrayBlocking(format: MLDSA.PrivateKey.Format, bytes: ByteArray): MLDSA.PrivateKey = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> decodeSeed(bytes)
            MLDSA.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLDSA.PrivateKey.Format.DER          -> decodeDer(bytes)
            MLDSA.PrivateKey.Format.PEM          -> decodeDer(unwrapPem(PemLabel.PrivateKey, bytes))
        }

        private fun decodeSeed(bytes: ByteArray): MlDsaPrivateKey {
            require(bytes.size == SEED_SIZE) { "Invalid ML-DSA seed size: ${bytes.size}, expected $SEED_SIZE" }
            return MlDsaPrivateKey(parameterSet, swiftTry { error ->
                bytes.useNSData { DwcMlDsaPrivateKey.decodeSeedWithParameterSet(swiftParameterSet, it, error) }
            })
        }

        private fun decodeDer(bytes: ByteArray): MLDSA.PrivateKey {
            val privateKey = decodeLatticePrivateKeyInfo(parameterSet.oid, bytes)
            val key = decodeSeed(privateKey.seed ?: expandedKeyNotSupported())
            val expandedKey = privateKey.expandedKey ?: return key
            // CryptoKit doesn't allow getting the expanded key from the seed,
            // so we check that `rho`, which is a prefix of both public and expanded private keys, matches
            val publicKey = key.getPublicKeyBlocking().encodeToByteArrayBlocking(MLDSA.PublicKey.Format.RAW)
            require(expandedKey.size > RHO_SIZE && publicKey.copyOf(RHO_SIZE).contentEquals(expandedKey.copyOf(RHO_SIZE))) {
                "ML-DSA seed doesn't match expanded private key"
            }
            return key
        }
    }

    private class KeyPairGenerator(
        private val parameterSet: MLDSA.ParameterSet,
        private val swiftParameterSet: DwcMlDsaParameterSet,
    ) : KeyGenerator<MLDSA.KeyPair> {
        override fun generateKeyBlocking(): MLDSA.KeyPair {
            val privateKey = MlDsaPrivateKey(parameterSet, swiftTry { error ->
                DwcMlDsaPrivateKey.generateWithParameterSet(swiftParameterSet, error)
            })
            return MlDsaKeyPair(privateKey.getPublicKeyBlocking(), privateKey)
        }
    }

    private class MlDsaKeyPair(
        override val publicKey: MLDSA.PublicKey,
        override val privateKey: MLDSA.PrivateKey,
    ) : MLDSA.KeyPair

    private class MlDsaPublicKey(
        private val parameterSet: MLDSA.ParameterSet,
        private val key: DwcMlDsaPublicKey,
    ) : MLDSA.PublicKey {
        override fun signatureVerifier(): SignatureVerifier = signatureVerifier(EmptyByteArray, null)

        override fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
        ): SignatureVerifier {
            validateSignatureOptions(context, preHashDigest)
            val contextCopy = context.copyOf()
            return object : SignatureVerifier {
                override fun createVerifyFunction(): VerifyFunction = AccumulatingVerifyFunction { data, signature ->
                    if (signature.size != parameterSet.signatureSize) return@AccumulatingVerifyFunction "Invalid signature size"
                    val isValid = data.useNSData { dataNs ->
                        signature.useNSData { signatureNs ->
                            contextCopy.useNSData { contextNs ->
                                key.verifyWithSignature(signatureNs, message = dataNs, context = contextNs)
                            }
                        }
                    }
                    if (isValid) null else "Signature verification failed"
                }
            }
        }

        override fun encodeToByteArrayBlocking(format: MLDSA.PublicKey.Format): ByteArray {
            val raw = key.rawRepresentation().toByteArray()
            return when (format) {
                MLDSA.PublicKey.Format.RAW -> raw
                MLDSA.PublicKey.Format.DER -> wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), raw)
                MLDSA.PublicKey.Format.PEM -> wrapPem(PemLabel.PublicKey, wrapSubjectPublicKeyInfo(PqcAlgorithmIdentifier(parameterSet.oid), raw))
            }
        }
    }

    private class MlDsaPrivateKey(
        private val parameterSet: MLDSA.ParameterSet,
        private val key: DwcMlDsaPrivateKey,
    ) : MLDSA.PrivateKey {
        private val publicKey by lazy { MlDsaPublicKey(parameterSet, key.publicKey()) }

        override fun getPublicKeyBlocking(): MLDSA.PublicKey = publicKey

        override fun signatureGenerator(): SignatureGenerator = signatureGenerator(EmptyByteArray, null, false)

        override fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>?,
            deterministic: Boolean,
        ): SignatureGenerator {
            validateSignatureOptions(context, preHashDigest)
            if (deterministic) error("Deterministic ML-DSA signing is not supported by CryptoKit provider")
            val contextCopy = context.copyOf()
            return object : SignatureGenerator {
                override fun createSignFunction(): SignFunction = AccumulatingSignFunction { data ->
                    swiftTry { error ->
                        data.useNSData { dataNs ->
                            contextCopy.useNSData { contextNs ->
                                key.signWithMessage(dataNs, context = contextNs, error = error)
                            }
                        }
                    }.toByteArray()
                }
            }
        }

        override fun encodeToByteArrayBlocking(format: MLDSA.PrivateKey.Format): ByteArray = when (format) {
            MLDSA.PrivateKey.Format.RAW.Seed     -> encodeSeed()
            MLDSA.PrivateKey.Format.RAW.Expanded -> expandedKeyNotSupported()
            MLDSA.PrivateKey.Format.DER          -> encodeDer()
            MLDSA.PrivateKey.Format.PEM          -> wrapPem(PemLabel.PrivateKey, encodeDer())
        }

        private fun encodeSeed(): ByteArray = key.seedRepresentation().toByteArray()

        private fun encodeDer(): ByteArray = encodeLatticePrivateKeyInfo(parameterSet.oid, encodeSeed(), null)
    }

    private fun validateSignatureOptions(context: ByteArray, preHashDigest: CryptographyAlgorithmId<Digest>?) {
        validateSignatureContext(context)
        if (preHashDigest != null) error("HashML-DSA (pre-hash) is not supported by CryptoKit provider")
    }

    private fun expandedKeyNotSupported(): Nothing =
        error("ML-DSA expanded private key is not supported by CryptoKit provider")

    private const val RHO_SIZE = 32
    private const val SEED_SIZE = 32
}

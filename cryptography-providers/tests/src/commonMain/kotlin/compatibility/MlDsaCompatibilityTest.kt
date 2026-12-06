/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.compatibility

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import dev.whyoleg.cryptography.providers.tests.compatibility.api.*
import dev.whyoleg.cryptography.random.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.io.bytestring.*
import kotlinx.serialization.*
import kotlin.test.*

private val publicKeyFormats = listOf(
    MLDSA.PublicKey.Format.RAW,
    MLDSA.PublicKey.Format.DER,
    MLDSA.PublicKey.Format.PEM,
).associateBy { it.name }

private val privateKeyFormats = listOf(
    MLDSA.PrivateKey.Format.RAW,
    MLDSA.PrivateKey.Format.RAW.Expanded,
    MLDSA.PrivateKey.Format.DER,
    MLDSA.PrivateKey.Format.PEM,
).associateBy { it.name }

abstract class MlDsaCompatibilityTest(
    provider: CryptographyProvider,
) : CompatibilityTest<MLDSA>(MLDSA, provider) {

    @Serializable
    private data class KeyParameters(val parameterSetName: String) : TestParameters {
        val parameterSet get() = MLDSA.ParameterSet.valueOf(parameterSetName)
    }

    override suspend fun CompatibilityTestScope<MLDSA>.generate(isStressTest: Boolean) {
        val keyIterations = if (isStressTest) 5 else 2
        val signatureIterations = if (isStressTest) 5 else 2
        val signatureParameters = PqcSignatureParameters.generate(this).associateWith {
            api.signatures.saveParameters(it)
        }

        MLDSA.ParameterSet.entries.forEach { parameterSet ->
            if (!supportsParameterSet(parameterSet)) return@forEach

            val keyParametersId = api.keyPairs.saveParameters(KeyParameters(parameterSet.name))
            algorithm.keyPairGenerator(parameterSet).generateKeys(keyIterations) { keyPair ->
                val publicKeyData = KeyData(keyPair.publicKey.encodeTo(publicKeyFormats.values, ::supportsFormat))
                val privateKeyData = KeyData(keyPair.privateKey.encodeTo(privateKeyFormats.values) { supportsGeneratedPrivateKeyFormat(it) })

                assertEquals(
                    publicKeyData.formats,
                    keyPair.privateKey.getPublicKey().encodeTo(publicKeyFormats.values, ::supportsFormat),
                )

                val keyReference = api.keyPairs.saveData(keyParametersId, KeyPairData(publicKeyData, privateKeyData))

                signatureParameters.forEach { (parameters, parametersId) ->
                    val generator = keyPair.privateKey.signatureGenerator(
                        parameters.context.toByteArray(), parameters.preHashDigest, parameters.deterministic
                    )
                    val verifier = keyPair.publicKey.signatureVerifier(parameters.context.toByteArray(), parameters.preHashDigest)
                    repeat(signatureIterations) {
                        val data = ByteString(CryptographyRandom.nextBytes(CryptographyRandom.nextInt(10000)))
                        val signature = generator.generateSignature(data)
                        verifier.assertVerifySignature(data, signature, "Initial Verify")
                        api.signatures.saveData(parametersId, SignatureData(keyReference, data, signature))
                    }
                }
            }
        }
    }

    override suspend fun CompatibilityTestScope<MLDSA>.validate() {
        val keyPairs = validateKeys()

        api.signatures.getParameters<PqcSignatureParameters> { parameters, parametersId, _ ->
            if (!parameters.isSupported(this)) return@getParameters
            val context = parameters.context.toByteArray()

            api.signatures.getData<SignatureData>(parametersId) { (keyReference, data, signature), _, _ ->
                val (publicKeys, privateKeys) = keyPairs[keyReference] ?: return@getData
                val verifiers = publicKeys.map { it.signatureVerifier(context, parameters.preHashDigest) }

                verifiers.forEach { it.assertVerifySignature(data, signature, "Verify") }

                privateKeys.forEach { privateKey ->
                    val newSignature = privateKey.signatureGenerator(context, parameters.preHashDigest, parameters.deterministic)
                        .generateSignature(data)
                    if (parameters.deterministic) assertContentEquals(signature, newSignature, "Deterministic signature")
                    verifiers.forEach { it.assertVerifySignature(data, newSignature, "Sign-Verify") }
                }
            }
        }
    }

    private suspend fun CompatibilityTestScope<MLDSA>.validateKeys() = buildMap {
        api.keyPairs.getParameters<KeyParameters> { keyParameters, parametersId, _ ->
            if (!supportsParameterSet(keyParameters.parameterSet)) return@getParameters

            val privateKeyDecoder = algorithm.privateKeyDecoder(keyParameters.parameterSet)
            val publicKeyDecoder = algorithm.publicKeyDecoder(keyParameters.parameterSet)

            api.keyPairs.getData<KeyPairData>(parametersId) { (public, private), keyReference, _ ->
                val publicKeys = publicKeyDecoder.decodeFrom(
                    formats = public.formats,
                    formatOf = publicKeyFormats::getValue,
                    supports = ::supportsFormat,
                    validate = { key, format, bytes -> assertPublicKeyEncoding(key, format, bytes) }
                )
                val privateKeys = private.formats.filterSupportedFormats(
                    formatOf = privateKeyFormats::getValue,
                    supports = ::supportsFormat,
                ).map { (format, bytes) ->
                    val key = privateKeyDecoder.decodeFromByteString(format, bytes)
                    assertPrivateKeyEncoding(key, format, private.formats)
                    val derivedPublicKey = when {
                        format != MLDSA.PrivateKey.Format.RAW.Expanded || supportsPublicKeyFromExpandedPrivateKey() -> {
                            val derivedPublicKey = key.getPublicKey()
                            public.formats.filterSupportedFormats(
                                formatOf = publicKeyFormats::getValue,
                                supports = ::supportsFormat,
                            ).forEach { (publicFormat, publicBytes) ->
                                assertPublicKeyEncoding(derivedPublicKey, publicFormat, publicBytes)
                            }
                            derivedPublicKey
                        }
                        else                                                                                         -> null
                    }
                    key to derivedPublicKey
                }
                // public keys derived from private keys are also used for verification
                put(keyReference, (publicKeys + privateKeys.mapNotNull { it.second }) to privateKeys.map { it.first })
            }
        }
    }

    private fun AlgorithmTestScope<MLDSA>.supportsGeneratedPrivateKeyFormat(format: MLDSA.PrivateKey.Format): Boolean =
        supportsFormat(format) && (format != MLDSA.PrivateKey.Format.RAW.Expanded || supportsExpandedPrivateKeyFromSeed())

    private suspend fun assertPublicKeyEncoding(key: MLDSA.PublicKey, format: MLDSA.PublicKey.Format, expected: ByteString) {
        when (format) {
            MLDSA.PublicKey.Format.RAW,
            MLDSA.PublicKey.Format.DER,
                                       -> assertContentEquals(expected, key.encodeToByteString(format), "Public Key $format encoding")
            MLDSA.PublicKey.Format.PEM -> {
                val expectedDocument = PemDocument.decode(expected)
                val actualDocument = PemDocument.decode(key.encodeToByteString(format))
                assertEquals(PemLabel.PublicKey, actualDocument.label)
                assertContentEquals(expectedDocument.content, actualDocument.content, "Public Key $format encoding")
            }
        }
    }

    // DER/PEM private keys can be encoded with seed, expanded key or both, so we compare RAW encodings
    // key decoded from the expanded encoding has no seed
    private suspend fun AlgorithmTestScope<MLDSA>.assertPrivateKeyEncoding(
        key: MLDSA.PrivateKey,
        decodedFrom: MLDSA.PrivateKey.Format,
        formats: Map<String, ByteString>,
    ) {
        val seedFormat = MLDSA.PrivateKey.Format.RAW
        val expandedFormat = MLDSA.PrivateKey.Format.RAW.Expanded
        if (decodedFrom != expandedFormat) formats[seedFormat.name]?.let { seed ->
            assertContentEquals(seed, key.encodeToByteString(seedFormat), "Private Key (from $decodedFrom) seed")
        }
        val supportsExpanded = supportsFormat(expandedFormat) && (decodedFrom == expandedFormat || supportsExpandedPrivateKeyFromSeed())
        if (supportsExpanded) formats[expandedFormat.name]?.let { expanded ->
            assertContentEquals(expanded, key.encodeToByteString(expandedFormat), "Private Key (from $decodedFrom) expanded")
        }
    }
}

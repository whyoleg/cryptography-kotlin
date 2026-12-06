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
    SLHDSA.PublicKey.Format.RAW,
    SLHDSA.PublicKey.Format.DER,
    SLHDSA.PublicKey.Format.PEM,
).associateBy { it.name }

private val privateKeyFormats = listOf(
    SLHDSA.PrivateKey.Format.RAW,
    SLHDSA.PrivateKey.Format.DER,
    SLHDSA.PrivateKey.Format.PEM,
).associateBy { it.name }

// `s` parameter sets are slow, so only fast ones are tested
private val parameterSets = listOf(
    SLHDSA.ParameterSet.SHA2_128f,
    SLHDSA.ParameterSet.SHAKE_128f,
)

abstract class SlhDsaCompatibilityTest(
    provider: CryptographyProvider,
) : CompatibilityTest<SLHDSA>(SLHDSA, provider) {

    @Serializable
    private data class KeyParameters(val parameterSetName: String) : TestParameters {
        val parameterSet get() = SLHDSA.ParameterSet(parameterSetName)
    }

    override suspend fun CompatibilityTestScope<SLHDSA>.generate(isStressTest: Boolean) {
        val keyIterations = if (isStressTest) 5 else 2
        val signatureIterations = if (isStressTest) 5 else 2
        val signatureParameters = PqcSignatureParameters.generate(this).associateWith {
            api.signatures.saveParameters(it)
        }

        parameterSets.forEach { parameterSet ->
            if (!supportsParameterSet(parameterSet)) return@forEach

            val keyParametersId = api.keyPairs.saveParameters(KeyParameters(parameterSet.name))
            algorithm.keyPairGenerator(parameterSet).generateKeys(keyIterations) { keyPair ->
                val publicKeyData = KeyData(keyPair.publicKey.encodeTo(publicKeyFormats.values, ::supportsFormat))
                val privateKeyData = KeyData(keyPair.privateKey.encodeTo(privateKeyFormats.values, ::supportsFormat))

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

    override suspend fun CompatibilityTestScope<SLHDSA>.validate() {
        val keyPairs = validateKeys()

        api.signatures.getParameters<PqcSignatureParameters> { parameters, parametersId, _ ->
            if (!parameters.isSupported(this)) return@getParameters
            val context = parameters.context.toByteArray()

            api.signatures.getData<SignatureData>(parametersId) { (keyReference, data, signature), _, _ ->
                val (publicKeys, privateKeys) = keyPairs[keyReference] ?: return@getData
                val verifiers = publicKeys.map { it.signatureVerifier(context, parameters.preHashDigest) } +
                        privateKeys.map { it.getPublicKey().signatureVerifier(context, parameters.preHashDigest) }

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

    private suspend fun CompatibilityTestScope<SLHDSA>.validateKeys() = buildMap {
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
                    public.formats.filterSupportedFormats(
                        formatOf = publicKeyFormats::getValue,
                        supports = ::supportsFormat,
                    ).forEach { (publicFormat, publicBytes) ->
                        assertPublicKeyEncoding(key.getPublicKey(), publicFormat, publicBytes)
                    }
                    key
                }
                put(keyReference, publicKeys to privateKeys)
            }
        }
    }

    private suspend fun assertPublicKeyEncoding(key: SLHDSA.PublicKey, format: SLHDSA.PublicKey.Format, expected: ByteString) {
        when (format) {
            SLHDSA.PublicKey.Format.RAW,
            SLHDSA.PublicKey.Format.DER,
                                       -> assertContentEquals(expected, key.encodeToByteString(format), "Public Key $format encoding")
            SLHDSA.PublicKey.Format.PEM -> {
                val expectedDocument = PemDocument.decode(expected)
                val actualDocument = PemDocument.decode(key.encodeToByteString(format))
                assertEquals(PemLabel.PublicKey, actualDocument.label)
                assertContentEquals(expectedDocument.content, actualDocument.content, "Public Key $format encoding")
            }
        }
    }

    private suspend fun AlgorithmTestScope<SLHDSA>.assertPrivateKeyEncoding(
        key: SLHDSA.PrivateKey,
        decodedFrom: SLHDSA.PrivateKey.Format,
        formats: Map<String, ByteString>,
    ) {
        formats.filterSupportedFormats(privateKeyFormats::getValue, ::supportsFormat).forEach { (format, expected) ->
            when (format) {
                SLHDSA.PrivateKey.Format.RAW,
                SLHDSA.PrivateKey.Format.DER,
                                            -> assertContentEquals(
                    expected,
                    key.encodeToByteString(format),
                    "Private Key (from $decodedFrom) $format encoding"
                )
                SLHDSA.PrivateKey.Format.PEM -> {
                    val expectedDocument = PemDocument.decode(expected)
                    val actualDocument = PemDocument.decode(key.encodeToByteString(format))
                    assertEquals(PemLabel.PrivateKey, actualDocument.label)
                    assertContentEquals(expectedDocument.content, actualDocument.content, "Private Key (from $decodedFrom) $format encoding")
                }
            }
        }
    }
}

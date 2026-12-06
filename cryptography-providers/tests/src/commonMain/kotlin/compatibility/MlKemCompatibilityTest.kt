/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.compatibility

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import dev.whyoleg.cryptography.providers.tests.compatibility.api.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.io.bytestring.*
import kotlinx.serialization.*
import kotlin.test.*

private val publicKeyFormats = listOf(
    MLKEM.PublicKey.Format.RAW,
    MLKEM.PublicKey.Format.DER,
    MLKEM.PublicKey.Format.PEM,
).associateBy { it.name }

private val privateKeyFormats = listOf(
    MLKEM.PrivateKey.Format.RAW,
    MLKEM.PrivateKey.Format.RAW.Expanded,
    MLKEM.PrivateKey.Format.DER,
    MLKEM.PrivateKey.Format.PEM,
).associateBy { it.name }

abstract class MlKemCompatibilityTest(
    provider: CryptographyProvider,
) : CompatibilityTest<MLKEM>(MLKEM, provider) {

    @Serializable
    private data class KeyParameters(val parameterSetName: String) : TestParameters {
        val parameterSet get() = MLKEM.ParameterSet.valueOf(parameterSetName)
    }

    @Serializable
    private data class KeyEncapsulationData(
        val keyReference: TestReference,
        val ciphertext: SerializableByteString,
        val sharedSecret: SerializableByteString,
    ) : TestData

    override suspend fun CompatibilityTestScope<MLKEM>.generate(isStressTest: Boolean) {
        val encapsulationParametersId = api.sharedSecrets.saveParameters(TestParameters.Empty)
        val keyIterations = if (isStressTest) 5 else 2
        val encapsulationIterations = if (isStressTest) 5 else 2

        MLKEM.ParameterSet.entries.forEach { parameterSet ->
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

                val encapsulator = keyPair.publicKey.keyEncapsulator()
                val decapsulator = keyPair.privateKey.keyDecapsulator()
                repeat(encapsulationIterations) {
                    val (sharedSecret, ciphertext) = encapsulator.encapsulate()
                    assertContentEquals(sharedSecret, decapsulator.decapsulate(ciphertext), "Initial Decapsulation")
                    api.sharedSecrets.saveData(
                        encapsulationParametersId,
                        KeyEncapsulationData(keyReference, ciphertext, sharedSecret)
                    )
                }
            }
        }
    }

    override suspend fun CompatibilityTestScope<MLKEM>.validate() {
        val keyPairs = validateKeys()

        api.sharedSecrets.getParameters<TestParameters.Empty> { _, parametersId, _ ->
            api.sharedSecrets.getData<KeyEncapsulationData>(parametersId) { (keyReference, ciphertext, sharedSecret), _, _ ->
                val (publicKeys, privateKeys) = keyPairs[keyReference] ?: return@getData

                privateKeys.forEach { privateKey ->
                    assertContentEquals(sharedSecret, privateKey.keyDecapsulator().decapsulate(ciphertext), "Decapsulation")
                }
                publicKeys.forEach { publicKey ->
                    val (newSharedSecret, newCiphertext) = publicKey.keyEncapsulator().encapsulate()
                    privateKeys.forEach { privateKey ->
                        assertContentEquals(
                            newSharedSecret,
                            privateKey.keyDecapsulator().decapsulate(newCiphertext),
                            "Encapsulation-Decapsulation"
                        )
                    }
                }
            }
        }
    }

    private suspend fun CompatibilityTestScope<MLKEM>.validateKeys() = buildMap {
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

    private fun AlgorithmTestScope<MLKEM>.supportsGeneratedPrivateKeyFormat(format: MLKEM.PrivateKey.Format): Boolean =
        supportsFormat(format) && (format != MLKEM.PrivateKey.Format.RAW.Expanded || supportsExpandedPrivateKeyFromSeed())

    private suspend fun assertPublicKeyEncoding(key: MLKEM.PublicKey, format: MLKEM.PublicKey.Format, expected: ByteString) {
        when (format) {
            MLKEM.PublicKey.Format.RAW,
            MLKEM.PublicKey.Format.DER,
                                       -> assertContentEquals(expected, key.encodeToByteString(format), "Public Key $format encoding")
            MLKEM.PublicKey.Format.PEM -> {
                val expectedDocument = PemDocument.decode(expected)
                val actualDocument = PemDocument.decode(key.encodeToByteString(format))
                assertEquals(PemLabel.PublicKey, actualDocument.label)
                assertContentEquals(expectedDocument.content, actualDocument.content, "Public Key $format encoding")
            }
        }
    }

    // DER/PEM private keys can be encoded with seed, expanded key or both, so we compare RAW encodings
    // key decoded from the expanded encoding has no seed
    private suspend fun AlgorithmTestScope<MLKEM>.assertPrivateKeyEncoding(
        key: MLKEM.PrivateKey,
        decodedFrom: MLKEM.PrivateKey.Format,
        formats: Map<String, ByteString>,
    ) {
        val seedFormat = MLKEM.PrivateKey.Format.RAW
        val expandedFormat = MLKEM.PrivateKey.Format.RAW.Expanded
        if (decodedFrom != expandedFormat) formats[seedFormat.name]?.let { seed ->
            assertContentEquals(seed, key.encodeToByteString(seedFormat), "Private Key (from $decodedFrom) seed")
        }
        val supportsExpanded = supportsFormat(expandedFormat) && (decodedFrom == expandedFormat || supportsExpandedPrivateKeyFromSeed())
        if (supportsExpanded) formats[expandedFormat.name]?.let { expanded ->
            assertContentEquals(expanded, key.encodeToByteString(expandedFormat), "Private Key (from $decodedFrom) expanded")
        }
    }
}

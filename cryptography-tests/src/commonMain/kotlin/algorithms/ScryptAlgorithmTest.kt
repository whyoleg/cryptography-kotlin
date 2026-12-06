/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.tests.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.BinarySize.Companion.bytes
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.tests.*
import dev.whyoleg.cryptography.tests.operations.*
import kotlinx.serialization.*
import kotlin.test.*

typealias ScryptTestGroupValidator = TestGroupValidator<ScryptTestParameters, SecretDerivationTestDataValidator>

@Serializable
data class ScryptTestParameters(
    val salt: SerializableByteString,
    val cost: Int,
    val blockSize: Int,
    val parallelization: Int,
    val outputSizeBytes: Int,
    // minimal memory required by the parameters, if `null`
    val maximumMemoryBytes: Long? = null,
) : TestParameters {
    val effectiveMaximumMemoryBytes: Long
        get() = maximumMemoryBytes ?: (128L * blockSize * (cost + 2L * parallelization + 4L))
}

// SCRYPT -> [salt, cost, block size, parallelization, output size, memory] -> [secret]
abstract class ScryptAlgorithmTest(cryptographyProvider: CryptographyProvider) : AlgorithmTest<Scrypt, ScryptTestGroupValidator>(
    provider = cryptographyProvider,
    algorithmId = Scrypt,
    algorithmLimitation = {
        when {
            provider.isBouncyCastle || provider.isOpenssl3 -> null
            provider.isJdkDefault                          -> fails("scrypt is supported only with BouncyCastle")
            else                                           -> fails("scrypt is not supported")
        }
    },
) {
    override fun TestValidatorScope.validator(algorithm: Scrypt): ScryptTestGroupValidator = group<ScryptTestParameters, _> { parameters ->
        secrets(
            derivation = algorithm.secretDerivation(parameters),
            secretSize = parameters.outputSizeBytes,
        )
    }

    // https://datatracker.ietf.org/doc/html/rfc7914#section-12
    @Test
    fun rfc7914() = test("rfc7914", TestDataSource.Specification) {
        group(
            ScryptTestParameters(salt = text(""), cost = 16, blockSize = 1, parallelization = 1, outputSizeBytes = 64),
            id = "TestCase1",
        ) {
            secret(
                input = text(""),
                secret = hex(
                    """
                    77 d6 57 62 38 65 7b 20 3b 19 ca 42 c1 8a 04 97
                    f1 6b 48 44 e3 07 4a e8 df df fa 3f ed e2 14 42
                    fc d0 06 9d ed 09 48 f8 32 6a 75 3a 0f c8 1f 17
                    e8 d3 e0 fb 2e 0d 36 28 cf 35 e2 0c 38 d1 89 06
                    """
                ),
            )
        }
        group(
            ScryptTestParameters(salt = text("NaCl"), cost = 1024, blockSize = 8, parallelization = 16, outputSizeBytes = 64),
            id = "TestCase2",
        ) {
            secret(
                input = text("password"),
                secret = hex(
                    """
                    fd ba be 1c 9d 34 72 00 78 56 e7 19 0d 01 e9 fe
                    7c 6a d7 cb c8 23 78 30 e7 73 76 63 4b 37 31 62
                    2e af 30 d9 2e 22 a3 88 6f f1 09 27 9d 98 30 da
                    c7 27 af b9 4a 83 ee 6d 83 60 cb df a2 cc 06 40
                    """
                ),
            )
        }
        group(
            ScryptTestParameters(salt = text("SodiumChloride"), cost = 16384, blockSize = 8, parallelization = 1, outputSizeBytes = 64),
            id = "TestCase3",
        ) {
            secret(
                input = text("pleaseletmein"),
                secret = hex(
                    """
                    70 23 bd cb 3a fd 73 48 46 1c 06 cd 81 fd 38 eb
                    fd a8 fb ba 90 4f 8e 3e a9 b5 43 f6 54 5d a1 f2
                    d5 43 29 55 61 3f 0f cf 62 d4 97 05 24 2a 9a f9
                    e6 1e 85 dc 0d 65 1e 40 df cf 01 7b 45 57 58 87
                    """
                ),
            )
        }
        group(
            ScryptTestParameters(salt = text("SodiumChloride"), cost = 1048576, blockSize = 8, parallelization = 1, outputSizeBytes = 64),
            id = "TestCase4",
            skip = "1 GiB of memory required by the parameters is too much",
        ) {
            secret(
                input = text("pleaseletmein"),
                secret = hex(
                    """
                    21 01 cb 9b 6a 51 1a ae ad db be 09 cf 70 f8 81
                    ec 56 8d 57 4a 2f fd 4d ab e5 ee 98 20 ad aa 47
                    8e 56 fd 8f 4b a5 d0 9f fa 1c 6d 92 7c 40 f4 c3
                    37 30 40 49 e8 a9 52 fb cb f4 5c 6f a7 7a 41 a4
                    """
                ),
            )
        }
    }

    @Test
    fun random() = test("random") { algorithm ->
        listOf(
            ScryptTestParameters(randomBytes(16), cost = 16, blockSize = 1, parallelization = 1, outputSizeBytes = 64),
            ScryptTestParameters(randomBytes(0), cost = 2, blockSize = 1, parallelization = 1, outputSizeBytes = 1),
            ScryptTestParameters(randomBytes(32), cost = 1024, blockSize = 8, parallelization = 2, outputSizeBytes = 32),
            // memory budget bigger than required
            ScryptTestParameters(
                randomBytes(100),
                cost = 256,
                blockSize = 4,
                parallelization = 1,
                outputSizeBytes = 100,
                maximumMemoryBytes = 32L * 1024 * 1024,
            ),
        ).forEach { parameters ->
            group(parameters) {
                generateSecrets(
                    derivation = algorithm.secretDerivation(parameters),
                    inputSizes = listOf(0, 1, 32, 1000),
                )
            }
        }
    }
}

private fun Scrypt.secretDerivation(parameters: ScryptTestParameters): SecretDerivation = secretDerivation(
    cost = parameters.cost,
    blockSize = parameters.blockSize,
    parallelization = parameters.parallelization,
    maximumMemoryBytes = parameters.effectiveMaximumMemoryBytes,
    outputSize = parameters.outputSizeBytes.bytes,
    salt = parameters.salt,
)

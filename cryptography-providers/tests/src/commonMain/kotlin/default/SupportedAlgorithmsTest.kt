/*
 * Copyright (c) 2023-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.default

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.tests.*
import kotlin.test.*

abstract class SupportedAlgorithmsTest(provider: CryptographyProvider) : ProviderTest(provider) {

    private fun ProviderTestScope.assertSupports(
        algorithmId: CryptographyAlgorithmId<*>,
        supported: Boolean = true,
    ) {
        val algorithm = provider.getOrNull(algorithmId)
        when {
            supported -> assertNotNull(algorithm, "Algorithm ${algorithmId.name} is not supported by ${provider.name} provider")
            else      -> assertNull(algorithm, "Algorithm ${algorithmId.name} is supported by ${provider.name} provider")
        }
    }

    @Test
    fun testSupported() = testWithProvider {
        // standalone BouncyCastle provider supports only algorithms not available via other providers
        if (context.provider.isBouncyCastle) {
            assertSupports(Scrypt)
            assertSupports(MLKEM)
            assertSupports(MLDSA)
            assertSupports(SLHDSA)

            assertSupports(AES.GCM, false)
            assertSupports(SHA256, false)
            assertSupports(ECDSA, false)
            assertSupports(EdDSA, false)
            return@testWithProvider
        }

        assertSupports(AES.OFB, !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(AES.CFB, !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(AES.ECB, !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(AES.CBC, !context.provider.isCryptoKit)
        assertSupports(AES.CFB8, !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(AES.CMAC, !context.provider.isApple && !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(AES.CTR, !context.provider.isCryptoKit)
        assertSupports(AES.GCM, !context.provider.isApple)
        assertSupports(AES.CCM, !context.provider.isApple && !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(ChaCha20Poly1305, !context.provider.isApple && !context.provider.isWebCrypto)

        assertSupports(HMAC)

        assertSupports(MD5, !context.provider.isWebCrypto)
        assertSupports(SHA1)
        assertSupports(SHA224, !context.provider.isWebCrypto && !context.provider.isCryptoKit)
        assertSupports(SHA256)
        assertSupports(SHA384)
        assertSupports(SHA512)

        val supportsSha3 = !context.provider.isWebCrypto && !context.provider.isApple && !context.provider.isCryptoKit
        assertSupports(SHA3_224, supportsSha3)
        assertSupports(SHA3_256, supportsSha3)
        assertSupports(SHA3_384, supportsSha3)
        assertSupports(SHA3_512, supportsSha3)

        assertSupports(RIPEMD160, !context.provider.isApple && !context.provider.isWebCrypto && !context.provider.isCryptoKit)

        assertSupports(ECDSA)
        assertSupports(ECDH, !context.provider.isApple)
        assertSupports(DH, !context.provider.isWebCrypto && !context.provider.isApple && !context.provider.isCryptoKit)
        assertSupports(DSA, !context.provider.isWebCrypto && !context.provider.isApple && !context.provider.isCryptoKit)

        assertSupports(EdDSA, !context.provider.isApple)
        assertSupports(XDH, !context.provider.isApple)

        assertSupports(RSA.PSS, !context.provider.isCryptoKit)
        assertSupports(RSA.OAEP, !context.provider.isCryptoKit)
        assertSupports(RSA.PKCS1, !context.provider.isCryptoKit)
        assertSupports(RSA.RAW, !context.provider.isWebCrypto && !context.provider.isCryptoKit)

        assertSupports(PBKDF2, !context.provider.isCryptoKit)
        assertSupports(HKDF)
        assertSupports(Scrypt, context.provider.isOpenssl3)

        val supportsPqc = context.provider.isOpenssl3 { isAtLeast(3, 5) }
        val jdkMajor = (context.platform as? TestPlatform.JDK)?.major
        when {
            // `javax.crypto.KEM`, ML-KEM and ML-DSA are available in JCA since JDK 24 (KEM API since JDK 21),
            // and are backported to recent updates of JDK 17 and 21, so support is not checked for JDK 17-23.
            // BouncyCastle JCA provider additionally requires `NamedParameterSpec` (JDK 11)
            context.provider.isJdk && jdkMajor != null -> {
                val kemSince = if (context.provider.isJdkBouncyCastle) 21 else 24
                val mlDsaSince = if (context.provider.isJdkBouncyCastle) 11 else 24
                if (jdkMajor < 17 || jdkMajor >= kemSince) assertSupports(MLKEM, jdkMajor >= kemSince)
                if (jdkMajor < 17 || jdkMajor >= mlDsaSince) assertSupports(MLDSA, jdkMajor >= mlDsaSince)
            }
            context.provider.isJdk                     -> {
                // depends on Android API level and security provider
            }
            context.provider.isCryptoKit               -> {
                // depends on OS version (26.0+) and Swift compiler version used to build the provider (6.2+)
            }
            context.provider.isWebCrypto               -> {
                // https://wicg.github.io/webcrypto-modern-algos/ is implemented in Node.js 24.7+, browsers are not checked
                val nodeVersion = (context.platform as? TestPlatform.WasmJs.NodeJS)?.version
                    ?.removePrefix("v")?.split(".")?.take(2)?.map(String::toInt)
                if (nodeVersion != null) {
                    val (major, minor) = nodeVersion
                    val supportsModernAlgorithms = major > 24 || (major == 24 && minor >= 7)
                    assertSupports(MLKEM, supportsModernAlgorithms)
                    assertSupports(MLDSA, supportsModernAlgorithms)
                }
            }
            else                                       -> {
                assertSupports(MLKEM, supportsPqc)
                assertSupports(MLDSA, supportsPqc)
            }
        }
        assertSupports(SLHDSA, supportsPqc)
    }
}

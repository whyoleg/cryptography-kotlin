/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.jdk.*
import kotlin.test.*

// checks that `JdkExtension` provided by this module fills JCA gaps for the JDK provider
class BcJdkExtensionTest {
    private val provider = CryptographyProvider.JDK
    private val javaVersion = System.getProperty("java.specification.version").removePrefix("1.").toInt()

    @Test
    fun testProvidersRegistration() {
        assertEquals(
            listOf(CryptographyProvider.JDK, CryptographyProvider.BouncyCastle),
            CryptographySystem.getRegisteredProviders()
        )
    }

    @Test
    fun testEcPublicKeyDerivation() {
        listOf(EC.Curve.P256, EC.Curve.P384, EC.Curve.P521).forEach { curve ->
            val algorithm = provider.get(ECDSA)
            val keyPair = algorithm.keyPairGenerator(curve).generateKeyBlocking()
            // RAW format contains only the private scalar, so the public key has to be derived
            val privateKey = algorithm.privateKeyDecoder(curve).decodeFromByteArrayBlocking(
                EC.PrivateKey.Format.RAW,
                keyPair.privateKey.encodeToByteArrayBlocking(EC.PrivateKey.Format.RAW)
            )
            assertContentEquals(
                keyPair.publicKey.encodeToByteArrayBlocking(EC.PublicKey.Format.DER),
                privateKey.getPublicKeyBlocking().encodeToByteArrayBlocking(EC.PublicKey.Format.DER),
                "EC $curve"
            )
        }
    }

    @Test
    fun testEdDsaPublicKeyDerivation() {
        if (javaVersion < 15) return

        EdDSA.Curve.entries.forEach { curve ->
            val algorithm = provider.get(EdDSA)
            val keyPair = algorithm.keyPairGenerator(curve).generateKeyBlocking()
            val privateKey = algorithm.privateKeyDecoder(curve).decodeFromByteArrayBlocking(
                EdDSA.PrivateKey.Format.RAW,
                keyPair.privateKey.encodeToByteArrayBlocking(EdDSA.PrivateKey.Format.RAW)
            )
            assertContentEquals(
                keyPair.publicKey.encodeToByteArrayBlocking(EdDSA.PublicKey.Format.RAW),
                privateKey.getPublicKeyBlocking().encodeToByteArrayBlocking(EdDSA.PublicKey.Format.RAW),
                "EdDSA $curve"
            )
        }
    }

    @Test
    fun testXdhPublicKeyDerivation() {
        if (javaVersion < 12) return

        XDH.Curve.entries.forEach { curve ->
            val algorithm = provider.get(XDH)
            val keyPair = algorithm.keyPairGenerator(curve).generateKeyBlocking()
            val privateKey = algorithm.privateKeyDecoder(curve).decodeFromByteArrayBlocking(
                XDH.PrivateKey.Format.RAW,
                keyPair.privateKey.encodeToByteArrayBlocking(XDH.PrivateKey.Format.RAW)
            )
            assertContentEquals(
                keyPair.publicKey.encodeToByteArrayBlocking(XDH.PublicKey.Format.RAW),
                privateKey.getPublicKeyBlocking().encodeToByteArrayBlocking(XDH.PublicKey.Format.RAW),
                "XDH $curve"
            )
        }
    }
}

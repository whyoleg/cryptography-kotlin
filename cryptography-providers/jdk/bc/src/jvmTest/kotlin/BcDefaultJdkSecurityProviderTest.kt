/*
 * Copyright (c) 2025-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.jdk.bc

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.bouncycastle.*
import dev.whyoleg.cryptography.providers.jdk.*
import kotlin.test.*

class BcDefaultJdkSecurityProviderTest {
    @Test
    fun testProviderName() {
        assertEquals(CryptographyProvider.JDK.name, "JDK (BC)")
    }

    @Test
    fun testStandaloneBouncyCastleProviderIsRegisteredAfterJdk() {
        val providers = CryptographySystem.getRegisteredProviders()
        assertEquals(listOf(CryptographyProvider.JDK, CryptographyProvider.BouncyCastle), providers)
    }

    @Test
    fun testDefaultProviderFallsBackToStandaloneBouncyCastleProvider() {
        // scrypt is not supported via JCA
        assertNull(CryptographyProvider.JDK.getOrNull(Scrypt))
        assertNotNull(CryptographySystem.getDefaultProvider().getOrNull(Scrypt))
    }
}

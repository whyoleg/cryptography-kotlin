/*
 * Copyright (c) 2023-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests.default

import dev.whyoleg.cryptography.*
import kotlin.test.*

abstract class DefaultProviderTest(private val provider: CryptographyProvider) {
    @Test
    fun test() {
        val registeredProviders = CryptographySystem.getRegisteredProviders()
        assertContains(registeredProviders, provider)

        // if multiple providers are registered (f.e. JDK and BouncyCastle), the default provider is composite
        if (registeredProviders.size == 1) {
            assertEquals(CryptographyProvider.Default.name, provider.name)
            assertEquals(CryptographyProvider.Default, provider)
        }
    }
}

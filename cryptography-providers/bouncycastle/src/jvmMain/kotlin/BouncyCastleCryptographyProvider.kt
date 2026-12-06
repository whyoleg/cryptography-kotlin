/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.providers.bouncycastle.algorithms.*

private val defaultProvider = lazy { BouncyCastleCryptographyProvider }

/**
 * Provider implemented on top of [BouncyCastle](https://www.bouncycastle.org) lightweight API.
 *
 * It doesn't use JCA and so doesn't require registering BouncyCastle as a security provider.
 * It's registered with lower priority than the JDK provider,
 * so it's used as a fallback for algorithms not supported by the JDK provider.
 */
public val CryptographyProvider.Companion.BouncyCastle: CryptographyProvider by defaultProvider

internal object BouncyCastleCryptographyProvider : CryptographyProvider() {
    override val name: String get() = "BouncyCastle"

    @Suppress("UNCHECKED_CAST")
    override fun <A : CryptographyAlgorithm> getOrNull(identifier: CryptographyAlgorithmId<A>): A? = when (identifier) {
        Scrypt -> BcScrypt
        MLKEM  -> BcMlKem
        MLDSA  -> BcMlDsa
        SLHDSA -> BcSlhDsa
        else   -> null
    } as A?
}

internal class BouncyCastleCryptographyProviderContainer : CryptographyProviderContainer {
    // lower precedence than JDK provider (100)
    override val priority: Int get() = 200
    override val provider: Lazy<CryptographyProvider> get() = defaultProvider
}

/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.jdk

import dev.whyoleg.cryptography.*
import java.util.*

/**
 * Extension point for the JDK provider, which allows filling the gaps of JCA,
 * which are not covered by standard JCA APIs, independently of the used [java.security.Provider].
 *
 * Implementations are discovered via [ServiceLoader].
 * F.e. `cryptography-provider-bouncycastle` provides an implementation based on BouncyCastle lightweight API.
 */
@CryptographyProviderApi
public interface JdkExtension {
    /**
     * Derives a public key from a private key.
     *
     * [privateKeyInfo] is a DER encoded PKCS#8 `PrivateKeyInfo` of the private key.
     * Returns a DER encoded `SubjectPublicKeyInfo` of the public key,
     * or `null` if derivation for the key is not supported by this extension.
     */
    public fun derivePublicKey(privateKeyInfo: ByteArray): ByteArray? = null
}

@OptIn(CryptographyProviderApi::class)
internal object JdkExtensions {
    private val extensions: List<JdkExtension> by lazy { loadViaServiceLoader().toList() }

    fun derivePublicKey(privateKey: JPrivateKey): ByteArray? {
        if (extensions.isEmpty()) return null
        val privateKeyInfo = privateKey.encoded ?: return null
        return extensions.firstNotNullOfOrNull { it.derivePublicKey(privateKeyInfo) }
    }

    fun publicKeyDerivationNotSupported(algorithm: String): Nothing = error(
        "Getting public key from private key for $algorithm is not supported in JDK provider without extensions, " +
                "add `cryptography-provider-bouncycastle` dependency to enable it"
    )
}

// uses specific calling convention to be optimized by R8
@OptIn(CryptographyProviderApi::class)
private fun loadViaServiceLoader(): Iterable<JdkExtension> = Iterable {
    ServiceLoader.load(
        JdkExtension::class.java,
        JdkExtension::class.java.classLoader
    ).iterator()
}

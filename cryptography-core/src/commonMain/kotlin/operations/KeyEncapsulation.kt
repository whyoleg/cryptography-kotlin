/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.operations

import dev.whyoleg.cryptography.*
import kotlinx.io.bytestring.*

/**
 * Generates a fresh shared secret and its encapsulation (ciphertext) using a public key
 * of a key encapsulation mechanism (KEM).
 *
 * The [ciphertext][KeyEncapsulationResult.ciphertext] should be sent to the owner of the corresponding private key,
 * who can recover the same [shared secret][KeyEncapsulationResult.sharedSecret] via [KeyDecapsulator].
 *
 * For the decapsulation counterpart, see [KeyDecapsulator].
 */
@SubclassOptInRequired(CryptographyProviderApi::class)
public interface KeyEncapsulator {
    /**
     * Generates a fresh shared secret and its encapsulation.
     *
     * Use [encapsulateBlocking] when calling from non-suspending code.
     */
    public suspend fun encapsulate(): KeyEncapsulationResult {
        return encapsulateBlocking()
    }

    /**
     * Generates a fresh shared secret and its encapsulation.
     *
     * Use [encapsulate] when calling from suspending code.
     */
    public fun encapsulateBlocking(): KeyEncapsulationResult
}

/**
 * The result of key encapsulation via [KeyEncapsulator]:
 * a [sharedSecret] and its encapsulation as [ciphertext].
 */
public class KeyEncapsulationResult(
    /**
     * The shared secret, which should be kept secret.
     *
     * The shared secret can be used directly as a symmetric key, or as input to a key derivation function like HKDF.
     */
    public val sharedSecret: ByteString,
    /**
     * The encapsulation of the [sharedSecret], which should be sent to the owner of the private key.
     */
    public val ciphertext: ByteString,
) {
    /**
     * Returns the [sharedSecret].
     */
    public operator fun component1(): ByteString = sharedSecret

    /**
     * Returns the [ciphertext].
     */
    public operator fun component2(): ByteString = ciphertext

    override fun toString(): String = "KeyEncapsulationResult(sharedSecret=<hidden>, ciphertext=$ciphertext)"
}

/**
 * Recovers a shared secret from its encapsulation (ciphertext) using a private key
 * of a key encapsulation mechanism (KEM).
 *
 * For the encapsulation counterpart, see [KeyEncapsulator].
 */
@SubclassOptInRequired(CryptographyProviderApi::class)
public interface KeyDecapsulator {
    /**
     * Recovers the shared secret from the given [ciphertext] and returns it as a [ByteArray].
     *
     * Use [decapsulateToByteArrayBlocking] when calling from non-suspending code.
     */
    public suspend fun decapsulateToByteArray(ciphertext: ByteArray): ByteArray {
        return decapsulateToByteArrayBlocking(ciphertext)
    }

    /**
     * Recovers the shared secret from the given [ciphertext] and returns it as a [ByteString].
     *
     * Use [decapsulateBlocking] when calling from non-suspending code.
     */
    public suspend fun decapsulate(ciphertext: ByteString): ByteString {
        return decapsulateToByteArray(ciphertext.asByteArray()).asByteString()
    }

    /**
     * Recovers the shared secret from the given [ciphertext] and returns it as a [ByteArray].
     *
     * Use [decapsulateToByteArray] when calling from suspending code.
     */
    public fun decapsulateToByteArrayBlocking(ciphertext: ByteArray): ByteArray

    /**
     * Recovers the shared secret from the given [ciphertext] and returns it as a [ByteString].
     *
     * Use [decapsulate] when calling from suspending code.
     */
    public fun decapsulateBlocking(ciphertext: ByteString): ByteString {
        return decapsulateToByteArrayBlocking(ciphertext.asByteArray()).asByteString()
    }
}

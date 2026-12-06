/*
 * Copyright (c) 2023-2025 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.webcrypto.internal

import kotlin.js.*

internal external interface SubtleCrypto {
    fun digest(algorithmName: String, data: Int8Array): Promise<ArrayBuffer>

    fun encrypt(algorithm: Algorithm, key: CryptoKey, data: Int8Array): Promise<ArrayBuffer>
    fun decrypt(algorithm: Algorithm, key: CryptoKey, data: Int8Array): Promise<ArrayBuffer>

    fun sign(algorithm: Algorithm, key: CryptoKey, data: Int8Array): Promise<ArrayBuffer>
    fun verify(algorithm: Algorithm, key: CryptoKey, signature: Int8Array, data: Int8Array): Promise<JsBoolean>

    fun deriveBits(algorithm: Algorithm, baseKey: CryptoKey, length: Int): Promise<ArrayBuffer>

    fun importKey(
        format: String, /*"raw" | "pkcs8" | "spki"*/
        keyData: JsAny, /*JSON if jwk, ArrayBuffer otherwise*/
        algorithm: Algorithm,
        extractable: Boolean,
        keyUsages: JsArray<JsString>,
    ): Promise<CryptoKey>

    fun exportKey(
        format: String, /*"raw" | "pkcs8" | "spki"*/
        key: CryptoKey,
    ): Promise<JsAny /*JSON if jwk, ArrayBuffer otherwise*/>

    fun generateKey(
        algorithm: Algorithm,
        extractable: Boolean,
        keyUsages: JsArray<JsString>,
    ): Promise<CryptoKey>

    @JsName("generateKey")
    fun generateKeyPair(
        algorithm: Algorithm,
        extractable: Boolean,
        keyUsages: JsArray<JsString>,
    ): Promise<CryptoKeyPair>

    // https://wicg.github.io/webcrypto-modern-algos/
    fun encapsulateBits(algorithm: Algorithm, encapsulationKey: CryptoKey): Promise<EncapsulatedBits>
    fun decapsulateBits(algorithm: Algorithm, decapsulationKey: CryptoKey, ciphertext: Int8Array): Promise<ArrayBuffer>
    fun getPublicKey(key: CryptoKey, keyUsages: JsArray<JsString>): Promise<CryptoKey>
}

internal external interface EncapsulatedBits : JsAny {
    val sharedKey: ArrayBuffer
    val ciphertext: ArrayBuffer
}

// `SubtleCrypto.supports` is defined in https://wicg.github.io/webcrypto-modern-algos/
// if it's not available, algorithms from the specification are considered as not supported
//language=JavaScript
internal fun subtleCryptoSupports(operation: String, algorithmName: String): Boolean = js(
    "(function () { var s = globalThis.crypto && globalThis.crypto.subtle; var c = s && s.constructor; return !!(c && typeof c.supports === 'function' && c.supports(operation, algorithmName)); })()"
)

private external interface Crypto {
    val subtle: SubtleCrypto?
}

//language=JavaScript
private fun getCrypto(): Crypto? = js("(globalThis ? globalThis.crypto : (window.crypto || window.msCrypto))")

internal fun getSubtleCrypto(): SubtleCrypto = requireNotNull(getCrypto()?.subtle) {
    "WebCrypto API is not available. Check Secure Contexts definition (https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts) or report an issue"
}

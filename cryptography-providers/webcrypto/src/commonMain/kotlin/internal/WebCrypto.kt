/*
 * Copyright (c) 2024-2025 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.webcrypto.internal

import kotlin.js.*
import kotlin.text.decodeToString
import kotlin.text.encodeToByteArray

internal object WebCrypto {
    private val subtle = getSubtleCrypto()


    suspend fun digest(algorithmName: String, data: ByteArray): ByteArray {
        return subtle.digest(algorithmName, data.toInt8Array()).await().toByteArray()
    }

    suspend fun encrypt(algorithm: Algorithm, key: CryptoKey, data: ByteArray): ByteArray {
        return subtle.encrypt(algorithm, key, data.toInt8Array()).await().toByteArray()
    }

    suspend fun decrypt(algorithm: Algorithm, key: CryptoKey, data: ByteArray): ByteArray {
        return subtle.decrypt(algorithm, key, data.toInt8Array()).await().toByteArray()
    }

    suspend fun sign(algorithm: Algorithm, key: CryptoKey, data: ByteArray): ByteArray {
        return subtle.sign(algorithm, key, data.toInt8Array()).await().toByteArray()
    }

    suspend fun verify(algorithm: Algorithm, key: CryptoKey, signature: ByteArray, data: ByteArray): Boolean {
        return subtle.verify(algorithm, key, signature.toInt8Array(), data.toInt8Array()).await().toBoolean()
    }

    suspend fun deriveBits(algorithm: Algorithm, baseKey: CryptoKey, length: Int): ByteArray {
        return subtle.deriveBits(algorithm, baseKey, length).await().toByteArray()
    }

    suspend fun importKey(
        format: String,
        keyData: ByteArray,
        algorithm: Algorithm,
        extractable: Boolean,
        keyUsages: Array<String>,
    ): CryptoKey {
        val key = when (format) {
            "jwk" -> jsonParse(keyData.decodeToString())
            else  -> keyData.toInt8Array()
        }
        return subtle.importKey(format, key, algorithm, extractable, keyUsages.toJsArray()).await()
    }

    suspend fun exportKey(format: String, key: CryptoKey): ByteArray {
        val keyData = subtle.exportKey(format, key).await()
        return when (format) {
            "jwk" -> jsonStringify(keyData).encodeToByteArray()
            else  -> keyData.unsafeCast<ArrayBuffer>().toByteArray()
        }
    }

    // for private -> public key conversion
    suspend fun reimportPrivateKeyAsPublicKey(
        privateKey: CryptoKey,
        extractable: Boolean,
        keyUsages: Array<String>,
    ): CryptoKey {
        val jwkKey = subtle.exportKey("jwk", privateKey).await()
        // `d` contains secret value, by which, WebCrypto decides, if it's public or private key
        deleteObjectField(jwkKey, "d")
        // jwk `key_ops` = WebCrypto `keyUsages`
        setObjectField(jwkKey, "key_ops", keyUsages.toJsArray())
        return subtle.importKey("jwk", jwkKey, privateKey.algorithm, extractable, keyUsages.toJsArray()).await()
    }

    suspend fun encapsulateBits(algorithm: Algorithm, encapsulationKey: CryptoKey): Pair<ByteArray, ByteArray> {
        val result = subtle.encapsulateBits(algorithm, encapsulationKey).await()
        return result.sharedKey.toByteArray() to result.ciphertext.toByteArray()
    }

    suspend fun decapsulateBits(algorithm: Algorithm, decapsulationKey: CryptoKey, ciphertext: ByteArray): ByteArray {
        return subtle.decapsulateBits(algorithm, decapsulationKey, ciphertext.toInt8Array()).await().toByteArray()
    }

    suspend fun getPublicKey(key: CryptoKey, keyUsages: Array<String>): CryptoKey {
        return subtle.getPublicKey(key, keyUsages.toJsArray()).await()
    }

    suspend fun generateKey(algorithm: Algorithm, extractable: Boolean, keyUsages: Array<String>): CryptoKey {
        return subtle.generateKey(algorithm, extractable, keyUsages.toJsArray()).await()
    }

    suspend fun generateKeyPair(algorithm: Algorithm, extractable: Boolean, keyUsages: Array<String>): CryptoKeyPair {
        return subtle.generateKeyPair(algorithm, extractable, keyUsages.toJsArray()).await()
    }
}

private fun jsonParse(string: String): JsAny = js("JSON.parse(string)")
private fun jsonStringify(any: JsAny): String = js("JSON.stringify(any)")
private fun deleteObjectField(obj: JsAny, key: String): Unit = js("delete obj[key]")
private fun setObjectField(obj: JsAny, key: String, value: JsArray<JsString>): Unit = js("obj[key] = value")

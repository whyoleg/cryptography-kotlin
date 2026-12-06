/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.base.operations

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*

/**
 * [SignFunction] which hashes data with [hashFunction] and signs the resulting digest with [sign].
 * Used for pre-hash signature variants, like HashML-DSA and HashSLH-DSA.
 */
@CryptographyProviderApi
public class PreHashSignFunction(
    private val hashFunction: HashFunction,
    private val sign: (digest: ByteArray) -> ByteArray,
) : SignFunction {
    override fun update(source: ByteArray, startIndex: Int, endIndex: Int) {
        hashFunction.update(source, startIndex, endIndex)
    }

    override fun signIntoByteArray(destination: ByteArray, destinationOffset: Int): Int {
        val signature = signToByteArray()
        checkBounds(destination.size, destinationOffset, destinationOffset + signature.size)
        signature.copyInto(destination, destinationOffset)
        return signature.size
    }

    override fun signToByteArray(): ByteArray = sign(finishHash())

    private fun finishHash(): ByteArray = hashFunction.hashToByteArray().also { hashFunction.reset() }

    override fun reset() {
        hashFunction.reset()
    }

    override fun close() {
        hashFunction.close()
    }
}

/**
 * [VerifyFunction] which hashes data with [hashFunction] and verifies the signature of the resulting digest with [verify].
 * [verify] should return `null` if the signature is valid, or an error message otherwise.
 * Used for pre-hash signature variants, like HashML-DSA and HashSLH-DSA.
 */
@CryptographyProviderApi
public class PreHashVerifyFunction(
    private val hashFunction: HashFunction,
    private val verify: (digest: ByteArray, signature: ByteArray) -> String?,
) : VerifyFunction {
    override fun update(source: ByteArray, startIndex: Int, endIndex: Int) {
        hashFunction.update(source, startIndex, endIndex)
    }

    override fun tryVerify(signature: ByteArray, startIndex: Int, endIndex: Int): Boolean {
        return verifyError(signature, startIndex, endIndex) == null
    }

    override fun verify(signature: ByteArray, startIndex: Int, endIndex: Int) {
        val error = verifyError(signature, startIndex, endIndex) ?: return
        error("Invalid signature: $error")
    }

    private fun verifyError(signature: ByteArray, startIndex: Int, endIndex: Int): String? {
        checkBounds(signature.size, startIndex, endIndex)
        val digest = hashFunction.hashToByteArray().also { hashFunction.reset() }
        return verify(digest, signature.copyOfRange(startIndex, endIndex))
    }

    override fun reset() {
        hashFunction.reset()
    }

    override fun close() {
        hashFunction.close()
    }
}

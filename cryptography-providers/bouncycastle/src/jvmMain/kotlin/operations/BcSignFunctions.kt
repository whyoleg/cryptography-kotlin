/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle.operations

import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import org.bouncycastle.crypto.*

// streaming sign/verify functions on top of updatable BC primitive (Signer or Digest)

internal class BcSignFunction(
    private val update: (ByteArray, Int, Int) -> Unit,
    private val sign: () -> ByteArray,
    private val reset: () -> Unit,
) : SignFunction {
    private var isClosed = false

    private fun ensureNotClosed() {
        check(!isClosed) { "Already closed" }
    }

    override fun update(source: ByteArray, startIndex: Int, endIndex: Int) {
        ensureNotClosed()
        checkBounds(source.size, startIndex, endIndex)
        update.invoke(source, startIndex, endIndex - startIndex)
    }

    override fun signIntoByteArray(destination: ByteArray, destinationOffset: Int): Int {
        val signature = signToByteArray()
        checkBounds(destination.size, destinationOffset, destinationOffset + signature.size)
        signature.copyInto(destination, destinationOffset)
        return signature.size
    }

    override fun signToByteArray(): ByteArray {
        ensureNotClosed()
        try {
            return sign.invoke()
        } finally {
            reset.invoke()
        }
    }

    override fun reset() {
        ensureNotClosed()
        reset.invoke()
    }

    override fun close() {
        isClosed = true
    }
}

internal class BcVerifyFunction(
    private val update: (ByteArray, Int, Int) -> Unit,
    private val verify: (signature: ByteArray) -> Boolean,
    private val reset: () -> Unit,
) : VerifyFunction {
    private var isClosed = false

    private fun ensureNotClosed() {
        check(!isClosed) { "Already closed" }
    }

    override fun update(source: ByteArray, startIndex: Int, endIndex: Int) {
        ensureNotClosed()
        checkBounds(source.size, startIndex, endIndex)
        update.invoke(source, startIndex, endIndex - startIndex)
    }

    override fun tryVerify(signature: ByteArray, startIndex: Int, endIndex: Int): Boolean {
        ensureNotClosed()
        checkBounds(signature.size, startIndex, endIndex)
        try {
            return verify.invoke(signature.copyOfRange(startIndex, endIndex))
        } catch (_: CryptoException) {
            return false
        } catch (_: IllegalArgumentException) {
            return false
        } finally {
            reset.invoke()
        }
    }

    override fun verify(signature: ByteArray, startIndex: Int, endIndex: Int) {
        check(tryVerify(signature, startIndex, endIndex)) { "Invalid signature" }
    }

    override fun reset() {
        ensureNotClosed()
        reset.invoke()
    }

    override fun close() {
        isClosed = true
    }
}

internal inline fun BcSignatureGenerator(crossinline createSignFunction: () -> SignFunction): SignatureGenerator =
    object : SignatureGenerator {
        override fun createSignFunction(): SignFunction = createSignFunction()
    }

internal inline fun BcSignatureVerifier(crossinline createVerifyFunction: () -> VerifyFunction): SignatureVerifier =
    object : SignatureVerifier {
        override fun createVerifyFunction(): VerifyFunction = createVerifyFunction()
    }

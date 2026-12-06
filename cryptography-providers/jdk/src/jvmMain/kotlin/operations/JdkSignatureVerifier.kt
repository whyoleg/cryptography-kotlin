/*
 * Copyright (c) 2023-2024 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.jdk.operations

import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.*
import dev.whyoleg.cryptography.providers.jdk.*
import java.security.spec.*

internal class JdkSignatureVerifier(
    state: JdkCryptographyState,
    private val key: JPublicKey,
    algorithm: String,
    private val parameters: AlgorithmParameterSpec?,
    // when set, signatures of other sizes are rejected without calling JCA, which throws on them
    private val signatureSize: Int? = null,
) : SignatureVerifier {
    private val signature = state.signature(algorithm)
    override fun createVerifyFunction(): VerifyFunction = JdkVerifyFunction(key, parameters, signatureSize, signature.borrowResource())
}

private class JdkVerifyFunction(
    private val key: JPublicKey,
    private val parameters: AlgorithmParameterSpec?,
    private val signatureSize: Int?,
    private val jsignature: Pooled.Resource<JSignature>,
) : VerifyFunction {
    init {
        reset()
    }

    override fun update(source: ByteArray, startIndex: Int, endIndex: Int) {
        checkBounds(source.size, startIndex, endIndex)
        val jsignature = jsignature.access()
        jsignature.update(source, startIndex, endIndex - startIndex)
    }

    override fun tryVerify(signature: ByteArray, startIndex: Int, endIndex: Int): Boolean {
        checkBounds(signature.size, startIndex, endIndex)
        if (signatureSize != null && endIndex - startIndex != signatureSize) {
            reset()
            return false
        }
        val jsignature = jsignature.access()

        return jsignature.verify(signature, startIndex, endIndex - startIndex)
    }

    override fun reset() {
        val jsignature = jsignature.access()
        jsignature.initVerify(key)
        parameters?.let(jsignature::setParameter)
    }

    override fun verify(signature: ByteArray, startIndex: Int, endIndex: Int) {
        check(tryVerify(signature, startIndex, endIndex)) { "Invalid signature" }
    }

    override fun close() {
        jsignature.close()
    }
}

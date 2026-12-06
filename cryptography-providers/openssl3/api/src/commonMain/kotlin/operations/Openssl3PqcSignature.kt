/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.openssl3.operations

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.operations.*
import dev.whyoleg.cryptography.providers.base.algorithms.*
import dev.whyoleg.cryptography.providers.base.operations.*
import dev.whyoleg.cryptography.providers.openssl3.algorithms.*
import dev.whyoleg.cryptography.providers.openssl3.internal.*
import dev.whyoleg.cryptography.providers.openssl3.internal.cinterop.*
import kotlinx.cinterop.*
import kotlin.experimental.*
import kotlin.native.ref.*

// ML-DSA and SLH-DSA signatures:
// * pure variant: OpenSSL adds the domain separator and context to the message
// * pre-hash variant: `M' = prefix || PH(M)` is passed to OpenSSL as is via `message-encoding=0`
internal class Openssl3PqcSignatureGenerator(
    private val privateKey: CPointer<EVP_PKEY>,
    context: ByteArray,
    private val preHashDigest: CryptographyAlgorithmId<Digest>?,
    private val deterministic: Boolean,
) : SignatureGenerator {
    @OptIn(ExperimentalNativeApi::class)
    private val cleaner = privateKey.upRef().cleaner()

    private val context = context.takeIf { it.isNotEmpty() }?.copyOf()
    private val prefix = preHashDigest?.let { preHashMessagePrefix(context, it) }

    init {
        validateSignatureContext(context)
    }

    override fun createSignFunction(): SignFunction = when (preHashDigest) {
        null -> AccumulatingSignFunction { data ->
            pqcSign(privateKey, data) { pqcSignatureParams(context, deterministic, rawMessage = false) }
        }
        else -> PreHashSignFunction(preHashFunction(preHashDigest)) { digest ->
            pqcSign(privateKey, prefix!! + digest) { pqcSignatureParams(null, deterministic, rawMessage = true) }
        }
    }
}

internal class Openssl3PqcSignatureVerifier(
    private val publicKey: CPointer<EVP_PKEY>,
    context: ByteArray,
    private val preHashDigest: CryptographyAlgorithmId<Digest>?,
) : SignatureVerifier {
    @OptIn(ExperimentalNativeApi::class)
    private val cleaner = publicKey.upRef().cleaner()

    private val context = context.takeIf { it.isNotEmpty() }?.copyOf()
    private val prefix = preHashDigest?.let { preHashMessagePrefix(context, it) }

    init {
        validateSignatureContext(context)
    }

    override fun createVerifyFunction(): VerifyFunction = when (preHashDigest) {
        null -> AccumulatingVerifyFunction { data, signature ->
            pqcVerify(publicKey, data, signature) { pqcSignatureParams(context, deterministic = false, rawMessage = false) }
        }
        else -> PreHashVerifyFunction(preHashFunction(preHashDigest)) { digest, signature ->
            pqcVerify(publicKey, prefix!! + digest, signature) { pqcSignatureParams(null, deterministic = false, rawMessage = true) }
        }
    }
}

private fun preHashFunction(digest: CryptographyAlgorithmId<Digest>): HashFunction {
    require(preHashDigestOid(digest) != null) { "Digest ${digest.name} is not supported for pre-hashing" }
    return Openssl3Digest(hashAlgorithmName(digest), digest).createHashFunction()
}

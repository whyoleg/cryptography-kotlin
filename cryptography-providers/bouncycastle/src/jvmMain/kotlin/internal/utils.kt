/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle.internal

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.random.*
import org.bouncycastle.crypto.digests.*
import java.security.*

internal val secureRandom: SecureRandom get() = CryptographySystem.getDefaultRandom().asSecureRandom()

internal fun CryptographyAlgorithmId<Digest>.bcDigest(): org.bouncycastle.crypto.Digest = when (this) {
    SHA224   -> SHA224Digest()
    SHA256   -> SHA256Digest()
    SHA384   -> SHA384Digest()
    SHA512   -> SHA512Digest()
    SHA3_224 -> SHA3Digest(224)
    SHA3_256 -> SHA3Digest(256)
    SHA3_384 -> SHA3Digest(384)
    SHA3_512 -> SHA3Digest(512)
    else     -> throw IllegalArgumentException("Unsupported digest: $name")
}

internal fun org.bouncycastle.crypto.Digest.finish(): ByteArray {
    val output = ByteArray(digestSize)
    doFinal(output, 0)
    return output
}

internal fun requireSize(bytes: ByteArray, expectedSize: Int, name: String) {
    require(bytes.size == expectedSize) { "Invalid $name size: expected $expectedSize bytes, but was ${bytes.size}" }
}

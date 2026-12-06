/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.bouncycastle.internal

import dev.whyoleg.cryptography.providers.jdk.*
import org.bouncycastle.crypto.params.*
import org.bouncycastle.crypto.util.*
import org.bouncycastle.math.ec.*

// fills JCA gaps for JDK provider using BouncyCastle lightweight API
internal class BcJdkExtension : JdkExtension {
    override fun derivePublicKey(privateKeyInfo: ByteArray): ByteArray? {
        val privateKey = try {
            PrivateKeyFactory.createKey(privateKeyInfo)
        } catch (_: Exception) {
            // unknown or unsupported key
            return null
        }
        val publicKey = when (privateKey) {
            is ECPrivateKeyParameters      -> ECPublicKeyParameters(
                FixedPointCombMultiplier().multiply(privateKey.parameters.g, privateKey.d).normalize(),
                privateKey.parameters
            )
            is Ed25519PrivateKeyParameters -> privateKey.generatePublicKey()
            is Ed448PrivateKeyParameters   -> privateKey.generatePublicKey()
            is X25519PrivateKeyParameters  -> privateKey.generatePublicKey()
            is X448PrivateKeyParameters    -> privateKey.generatePublicKey()
            // JCA doesn't allow getting public key for ML-DSA keys decoded from the expanded private key
            is MLDSAPrivateKeyParameters   -> privateKey.publicKeyParameters ?: return null
            is MLKEMPrivateKeyParameters   -> privateKey.publicKeyParameters ?: return null
            else                           -> return null
        }
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicKey).encoded
    }
}

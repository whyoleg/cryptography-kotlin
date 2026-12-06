/*
 * Copyright (c) 2023-2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.providers.tests

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.BinarySize.Companion.bytes
import dev.whyoleg.cryptography.algorithms.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.serialization.asn1.*
import dev.whyoleg.cryptography.serialization.asn1.modules.*
import dev.whyoleg.cryptography.serialization.pem.*
import kotlinx.io.bytestring.*

fun AlgorithmTestScope<*>.supportsFunctions() = supports {
    when {
        provider.isWebCrypto -> "Incremental functions"
        else                 -> null
    }
}

fun AlgorithmTestScope<ECDSA>.supportsSignatureDigest(digest: CryptographyAlgorithmId<Digest>?): Boolean = when (digest) {
    null -> supports {
        when {
            provider.isJdkDefault || provider.isWebCrypto || provider.isCryptoKit -> "ECDSA without digest"
            else                                                                  -> null
        }
    }
    else -> supportsDigest(digest)
}

fun AlgorithmTestScope<DSA>.supportsDsaParameters(subprimeSizeBits: Int?): Boolean = supports {
    when {
        subprimeSizeBits != null &&
                (provider.isJdkBouncyCastle || provider.isJdkDefault && platform.isAndroid) -> "DSAGenParameterSpec is not supported by BouncyCastle and Android"
        else                                                                             -> null
    }
}

fun AlgorithmTestScope<DSA>.supportsDsaSignatureDigest(digest: CryptographyAlgorithmId<Digest>?): Boolean = when (digest) {
    null -> supports {
        when {
            provider.isJdkDefault -> "DSA without digest (uses RawDSA TLS specific)"
            else                  -> null
        }
    }
    else -> when (supportsDigest(digest)) {
        // support was added with SHA3 family in https://bugs.openjdk.org/browse/JDK-8252260
        true  -> supports {
            when {
                digest == SHA384 || digest == SHA512 &&
                        provider.isJdkDefault &&
                        (platform.isJdk { major < 17 } || platform.isAndroid) -> "DSA with SHA384 or SHA512 digest"
                else                                                          -> null
            }
        }
        false -> false
    }
}

fun AlgorithmTestScope<*>.supportsDigest(digest: CryptographyAlgorithmId<Digest>): Boolean = supports {
    val sha3Algorithms = setOf(SHA3_224, SHA3_256, SHA3_384, SHA3_512)

    when {
        (digest == SHA224 || digest in sha3Algorithms) &&
                (provider.isWebCrypto || provider.isCryptoKit) -> digest.name

        digest in sha3Algorithms &&
                provider.isApple                               -> digest.name

        digest in sha3Algorithms &&
                provider.isJdkDefault &&
                (platform.isJdk { major < 17 } || platform.isAndroid) -> "${digest.name} signatures on old JDK"

        digest == RIPEMD160 && (provider.isJdkDefault || provider.isApple || provider.isWebCrypto || provider.isCryptoKit)
                                                               -> digest.name

        else                                                   -> null
    }
}

fun AlgorithmTestScope<*>.supportsFormat(format: EncodingFormat): Boolean = supports {
    when {
        format.name == "JWK" &&
                (algorithm is EC<*, *, *> || algorithm is XDH || algorithm is EdDSA) &&
                provider.isJdkDefault -> "JWK format not always supported because can't infer public key from private key without BouncyCastle"
        (format == MLKEM.PrivateKey.Format.RAW.Expanded || format == MLDSA.PrivateKey.Format.RAW.Expanded) &&
                (provider.isWebCrypto || provider.isCryptoKit)
                                      -> "expanded private key"
        format == EC.PublicKey.Format.RAW.Compressed &&
                (provider.isApple || provider.isWebCrypto && platform.isBrowserSafari)
                                      -> "compressed key format"
        else                          -> null
    }
}

// WebCrypto doesn't support encryption without padding
fun AlgorithmTestScope<AES.CBC>.supportsPadding(padding: Boolean): Boolean = supports {
    when {
        provider.isWebCrypto && !padding -> "no padding"
        else                             -> null
    }
}

// CryptoKit supports only the default tag size
fun AlgorithmTestScope<AES.GCM>.supportsTagSize(tagSize: BinarySize): Boolean = supports {
    when {
        provider.isCryptoKit && tagSize != 16.bytes -> "non-default tag size"
        else                                        -> null
    }
}

// WebCrypto BROWSER(or only chromium) doesn't support 192bits
// https://bugs.chromium.org/p/chromium/issues/detail?id=533699
fun AlgorithmTestScope<out AES<*>>.supportsKeySize(keySizeBits: Int): Boolean = supports {
    when {
        provider.isWebCrypto && platform.isBrowser && keySizeBits == 192 -> "192 bits key"
        else                                                             -> null
    }
}

// we do test only safari and chrome
fun AlgorithmTestScope<*>.supportsDataInput(inputSize: Int): Boolean = supports {
    when {
        inputSize == 0 &&
                provider.isWebCrypto && platform.isBrowserSafari -> "empty data input"
        else                                                     -> null
    }
}

fun AlgorithmTestScope<RSA.PSS>.supportsSaltSize(saltSize: Int?, digestSize: Int): Boolean = supports {
    when {
        saltSize != null &&
                provider.isApple                                 -> "custom saltSize"
        saltSize != null && saltSize > digestSize &&
                provider.isWebCrypto && platform.isBrowserSafari -> "saltSize bigger than digestSize=`$digestSize`"
        else                                                     -> null
    }
}

fun AlgorithmTestScope<RSA.OAEP>.supportsAssociatedData(associatedDataSize: Int?): Boolean = supports {
    when {
        provider.isApple && associatedDataSize != null -> "associatedData"
        else                                           -> null
    }
}

fun AlgorithmTestScope<RSA.PKCS1>.supportsEncryption(): Boolean = supports {
    when {
        provider.isWebCrypto -> "PKCS1 encryption"
        else                 -> null
    }
}

fun AlgorithmTestScope<out EC<*, *, *>>.supportsCurve(curve: EC.Curve): Boolean = supports {
    when {
        // JDK default, WebCrypto and Apple don't support secp256k1 or brainpool
        curve in listOf(
            EC.Curve.secp256k1,
            EC.Curve.brainpoolP256r1,
            EC.Curve.brainpoolP384r1,
            EC.Curve.brainpoolP512r1,
        ) && (provider.isJdkDefault || provider.isWebCrypto || provider.isApple || provider.isCryptoKit) -> "ECDSA ${curve.name}"

        else                                                                                             -> null
    }
}

fun AlgorithmTestScope<EdDSA>.supportsCurve(curve: EdDSA.Curve): Boolean = supports {
    when {
        curve == EdDSA.Curve.Ed448 && (
                provider.isCryptoKit ||
                        (provider.isWebCrypto && platform.isBrowser) ||
                        (provider.isJdkDefault && platform.isAndroid))
            -> "EdDSA ${curve.name}"
        else -> null
    }
}

fun AlgorithmTestScope<XDH>.supportsCurve(curve: XDH.Curve): Boolean = supports {
    when {
        curve == XDH.Curve.X448 && (
                provider.isCryptoKit ||
                        (provider.isWebCrypto && platform.isBrowser) ||
                        (provider.isJdkDefault && platform.isAndroid))
            -> "XDH ${curve.name}"
        else -> null
    }
}

// TODO: we should have better tests for this...
fun AlgorithmTestScope<*>.supportsPublicKeyAccess(error: Throwable): Boolean = supports {
    when {
        // JDK provider requires `JdkExtension` (f.e. from `cryptography-provider-bouncycastle`) to derive public keys
        provider.isJdkDefault &&
                (algorithm is EC<*, *, *> || algorithm is XDH || algorithm is EdDSA) &&
                error.message?.startsWith("Getting public key from private key for ") == true &&
                error.message?.contains(" is not supported in JDK provider without extensions") == true -> error.message!!
        else                                                                                                -> null
    }
}

fun AlgorithmTestScope<out EC<*, *, *>>.supportsPrivateKeyDecoding(
    format: EC.PrivateKey.Format,
    key: ByteString,
    otherContext: TestContext,
): Boolean = supports {
    fun hasPublicKey(): Boolean {
        fun validateEcPrivateKey(bytes: ByteString) =
            Der.decodeFromByteArray(EcPrivateKey.serializer(), bytes.toByteArray()).publicKey != null

        fun decodePki(bytes: ByteString): ByteString =
            ByteString(Der.decodeFromByteArray(PrivateKeyInfo.serializer(), bytes.toByteArray()).privateKey)

        return validateEcPrivateKey(
            when (format) {
                EC.PrivateKey.Format.JWK      -> return true
                EC.PrivateKey.Format.RAW      -> return false
                EC.PrivateKey.Format.DER      -> decodePki(key)
                EC.PrivateKey.Format.DER.SEC1 -> key
                EC.PrivateKey.Format.PEM      -> decodePki(PemDocument.decode(key).content)
                EC.PrivateKey.Format.PEM.SEC1 -> PemDocument.decode(key).content
            }
        )
    }

    when {
        provider.isApple
                && format == EC.PrivateKey.Format.RAW -> "private key '$format' format"
        (provider.isApple || provider.isWebCrypto && platform.isBrowserSafari)
                && !hasPublicKey()                    -> "private key '$format' format without 'publicKey' from ${otherContext.provider}"
        else                                          -> null
    }
}

fun AlgorithmTestScope<EdDSA>.supportsPrivateKeyDecoding(
    format: EdDSA.PrivateKey.Format,
    key: ByteString,
    otherContext: TestContext,
): Boolean = supports {
    fun hasPublicKey(): Boolean {
        val pkiDer = when (format) {
            EdDSA.PrivateKey.Format.JWK -> return false
            EdDSA.PrivateKey.Format.RAW -> return false
            EdDSA.PrivateKey.Format.DER -> key
            EdDSA.PrivateKey.Format.PEM -> PemDocument.decode(key).content
        }

        return Der.decodeFromByteArray(PrivateKeyInfo.serializer(), pkiDer.toByteArray()).publicKey != null
    }

    when {
        // they don't support when there is `publicKey` in PrivateKeyInfo :)
        ((provider.isWebCrypto && platform.isBrowser) ||
                provider.isOpenssl3 { version.startsWith("3.0") } ||
                (provider.isJdk && platform.isAndroid))
                && hasPublicKey() -> "private key '$format' format with 'publicKey' from ${otherContext.provider}"
        else                      -> null
    }
}

fun AlgorithmTestScope<XDH>.supportsPrivateKeyDecoding(
    format: XDH.PrivateKey.Format,
    key: ByteString,
    otherContext: TestContext,
): Boolean = supports {
    fun hasPublicKey(): Boolean {
        val pkiDer = when (format) {
            XDH.PrivateKey.Format.JWK -> return false
            XDH.PrivateKey.Format.RAW -> return false
            XDH.PrivateKey.Format.DER -> key
            XDH.PrivateKey.Format.PEM -> PemDocument.decode(key).content
        }

        return Der.decodeFromByteArray(PrivateKeyInfo.serializer(), pkiDer.toByteArray()).publicKey != null
    }

    when {
        // they don't support when there is `publicKey` in PrivateKeyInfo :)
        ((provider.isWebCrypto && platform.isBrowser) ||
                provider.isOpenssl3 { version.startsWith("3.0") } ||
                (provider.isJdk && platform.isAndroid))
                && hasPublicKey() -> "private key '$format' format with 'publicKey' from ${otherContext.provider}"
        else                      -> null
    }
}

fun AlgorithmTestScope<MLKEM>.supportsParameterSet(parameterSet: MLKEM.ParameterSet): Boolean = supports {
    when {
        parameterSet == MLKEM.ParameterSet.MLKEM512 &&
                (provider.isCryptoKit || provider.isWebCrypto && platform.isBrowser) -> "ML-KEM-512"
        else                                                                         -> null
    }
}

fun AlgorithmTestScope<MLDSA>.supportsParameterSet(parameterSet: MLDSA.ParameterSet): Boolean = supports {
    when {
        provider.isCryptoKit && parameterSet == MLDSA.ParameterSet.MLDSA44 -> "ML-DSA-44"
        else                                                               -> null
    }
}

fun AlgorithmTestScope<SLHDSA>.supportsParameterSet(parameterSet: SLHDSA.ParameterSet): Boolean = supports {
    when {
        else -> null
    }
}

// ML-KEM and ML-DSA expanded private key can be encoded only for keys decoded from expanded private key,
// as JCA doesn't allow getting the expanded private key from the seed
fun AlgorithmTestScope<*>.supportsExpandedPrivateKeyFromSeed(): Boolean = supports {
    when {
        provider.isJdk -> "expanded private key from seed"
        else           -> null
    }
}

// JDK provider can't get ML-DSA public key from expanded private key without BouncyCastle
fun AlgorithmTestScope<MLDSA>.supportsPublicKeyFromExpandedPrivateKey(): Boolean = supports {
    when {
        provider.isJdkDefault -> "public key from expanded private key without BouncyCastle"
        else                  -> null
    }
}

// ML-DSA and SLH-DSA signing options
fun AlgorithmTestScope<*>.supportsSignatureContext(): Boolean = supports {
    when {
        provider.isJdk -> "signature context"
        else           -> null
    }
}

fun AlgorithmTestScope<*>.supportsPreHashDigest(digest: CryptographyAlgorithmId<Digest>): Boolean = supports {
    when {
        provider.isJdk || provider.isWebCrypto || provider.isCryptoKit -> "pre-hash signatures"
        else                                                           -> null
    }
}

fun AlgorithmTestScope<*>.supportsDeterministicSignature(): Boolean = supports {
    when {
        provider.isWebCrypto || provider.isCryptoKit -> "deterministic signatures"
        else                                         -> null
    }
}

fun AlgorithmTestScope<DH>.supportsComplexParameterGeneration(): Boolean = supports {
    when {
        provider.isJdkBouncyCastle -> "DH parameter generation is very slow with BouncyCastle"
        provider.isOpenssl3 -> "DH parameter generation is very slow on Openssl"
        platform.isAndroid  -> "DH parameter generation is very slow on Android"
        else                    -> null
    }
}

fun ProviderTestScope.supports(algorithmId: CryptographyAlgorithmId<*>): Boolean = validate {
    when (algorithmId) {
        Scrypt if !provider.isBouncyCastle && !provider.isOpenssl3                              -> "scrypt is only supported by BouncyCastle and OpenSSL3"
        AES.CMAC if provider.isJdkDefault                                                       -> "Default JDK provider doesn't support AES-CMAC, only supported with BouncyCastle"
        AES.CCM if provider.isJdkDefault -> "Default JDK provider doesn't support AES-CCM, only supported with BouncyCastle"
        RSA.PSS if provider.isJdkDefault && platform.isAndroid                                  -> "JDK provider on Android doesn't support RSASSA-PSS"
        ChaCha20Poly1305 if provider.isJdkDefault && platform.isJdk { major < 11 }              -> "Default JDK provider supports ChaCha20-Poly1305 from JDK 11"
        EdDSA if provider.isJdkDefault && (platform.isJdk { major < 15 } || platform.isAndroid) -> "Default JDK may not support EdDSA before JDK 15"
        // it's supported from JDK 11, but has wrong encoding because of https://bugs.openjdk.org/browse/JDK-8213363
        XDH if provider.isJdkDefault && platform.isJdk { major < 12 }                           -> "Default JDK may not support XDH before JDK 11"
        else                             -> null
    }
}

private fun ProviderTestScope.supports(condition: TestContext.() -> String?): Boolean {
    return validate { condition()?.let { "'$it' is not supported" } }
}

private fun ProviderTestScope.validate(condition: TestContext.() -> String?): Boolean {
    val reason = condition(context) ?: return true
    logger.print("SKIP: $reason")
    return false
}

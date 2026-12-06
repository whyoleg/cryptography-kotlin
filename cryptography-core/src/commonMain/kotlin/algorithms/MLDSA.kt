/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import kotlinx.io.bytestring.*

/**
 * Module-Lattice-Based Digital Signature Algorithm (ML-DSA)
 * as defined in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
 *
 * ML-DSA is a post-quantum digital signature algorithm.
 * By default, signatures are generated in the pure mode (the whole message is signed) with an empty context,
 * using hedged (randomized) signing.
 *
 * ```
 * val keys = provider.get(MLDSA).keyPairGenerator(MLDSA.ParameterSet.MLDSA65).generateKey()
 * val signature = keys.privateKey.signatureGenerator().generateSignature(data)
 * keys.publicKey.signatureVerifier().verifySignature(data, signature)
 * ```
 *
 * The signing can be customized:
 * * `context` – a context string (up to 255 bytes) which binds a signature to a specific application or protocol.
 *   The same context must be used for verification.
 * * `preHashDigest` – when not `null`, the HashML-DSA variant is used:
 *   the message is hashed with the given digest before signing.
 *   The same digest must be used for verification.
 * * `deterministic` – when `true`, the deterministic variant of signing is used,
 *   which produces the same signature for the same key, message and context.
 *   The hedged (randomized) variant is recommended unless deterministic signatures are required.
 *
 * For hash-based post-quantum signatures, see [SLHDSA].
 */
@SubclassOptInRequired(CryptographyProviderApi::class)
public interface MLDSA : CryptographyAlgorithm {
    override val id: CryptographyAlgorithmId<MLDSA> get() = Companion

    public companion object : CryptographyAlgorithmId<MLDSA>("ML-DSA")

    /**
     * ML-DSA parameter sets
     * as defined in [FIPS 204 Section 4](https://csrc.nist.gov/pubs/fips/204/final).
     */
    public enum class ParameterSet {
        /**
         * ML-DSA-44, security category 2.
         */
        MLDSA44,

        /**
         * ML-DSA-65, security category 3. Recommended for general use.
         */
        MLDSA65,

        /**
         * ML-DSA-87, security category 5.
         */
        MLDSA87,
    }

    /**
     * Returns a [Decoder] that decodes ML-DSA public keys of the given [parameterSet]
     * from the specified [PublicKey.Format].
     */
    public fun publicKeyDecoder(parameterSet: ParameterSet): Decoder<PublicKey.Format, PublicKey>

    /**
     * Returns a [Decoder] that decodes ML-DSA private keys of the given [parameterSet]
     * from the specified [PrivateKey.Format].
     */
    public fun privateKeyDecoder(parameterSet: ParameterSet): Decoder<PrivateKey.Format, PrivateKey>

    /**
     * Returns a [KeyGenerator] that generates ML-DSA key pairs of the given [parameterSet].
     */
    public fun keyPairGenerator(parameterSet: ParameterSet): KeyGenerator<KeyPair>

    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface KeyPair {
        public val publicKey: PublicKey
        public val privateKey: PrivateKey
    }

    /**
     * An ML-DSA public key that provides signature verification via [signatureVerifier].
     */
    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface PublicKey : Encodable<PublicKey.Format> {
        /**
         * Returns a [SignatureVerifier] that verifies pure ML-DSA signatures with an empty context.
         */
        public fun signatureVerifier(): SignatureVerifier

        /**
         * Returns a [SignatureVerifier] that verifies ML-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashML-DSA signatures with the given digest are verified.
         */
        public fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
        ): SignatureVerifier

        /**
         * Returns a [SignatureVerifier] that verifies ML-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashML-DSA signatures with the given digest are verified.
         */
        public fun signatureVerifier(
            context: ByteString,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
        ): SignatureVerifier = signatureVerifier(context.toByteArray(), preHashDigest)

        /**
         * Encoding formats for ML-DSA public keys.
         */
        public sealed class Format : EncodingFormat {
            final override fun toString(): String = name

            /**
             * Raw public key encoding
             * as defined in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
             */
            public data object RAW : Format() {
                override val name: String get() = "RAW"
            }

            /**
             * DER encoding of `SubjectPublicKeyInfo`
             * as defined in [RFC 9881](https://datatracker.ietf.org/doc/html/rfc9881).
             */
            public data object DER : Format() {
                override val name: String get() = "DER"
            }

            /**
             * [PEM](https://datatracker.ietf.org/doc/html/rfc7468) encoding of `SubjectPublicKeyInfo`
             * as defined in [RFC 9881](https://datatracker.ietf.org/doc/html/rfc9881).
             */
            public data object PEM : Format() {
                override val name: String get() = "PEM"
            }
        }
    }

    /**
     * An ML-DSA private key that provides signature generation via [signatureGenerator].
     */
    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface PrivateKey : Encodable<PrivateKey.Format>, PublicKeyAccessor<PublicKey> {
        /**
         * Returns a [SignatureGenerator] that generates pure ML-DSA signatures with an empty context
         * using hedged (randomized) signing.
         */
        public fun signatureGenerator(): SignatureGenerator

        /**
         * Returns a [SignatureGenerator] that generates ML-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashML-DSA signatures with the given digest are generated.
         * When [deterministic] is `true`, deterministic signing is used instead of hedged (randomized) signing.
         */
        public fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
            deterministic: Boolean = false,
        ): SignatureGenerator

        /**
         * Returns a [SignatureGenerator] that generates ML-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashML-DSA signatures with the given digest are generated.
         * When [deterministic] is `true`, deterministic signing is used instead of hedged (randomized) signing.
         */
        public fun signatureGenerator(
            context: ByteString,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
            deterministic: Boolean = false,
        ): SignatureGenerator = signatureGenerator(context.toByteArray(), preHashDigest, deterministic)

        /**
         * Encoding formats for ML-DSA private keys.
         */
        public sealed class Format : EncodingFormat {
            final override fun toString(): String = name

            /**
             * Raw private key encoding.
             */
            public sealed class RAW : Format() {
                /**
                 * Raw 32-byte seed `ξ` from which the key pair is deterministically derived
                 * as defined in [FIPS 204 Algorithm 6](https://csrc.nist.gov/pubs/fips/204/final).
                 *
                 * This is the recommended and most portable private key representation.
                 */
                public companion object Seed : RAW() {
                    override val name: String get() = "RAW"
                }

                /**
                 * Raw expanded private key encoding
                 * as defined in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
                 *
                 * The seed can't be recovered from the expanded key,
                 * so keys decoded from this format can't be encoded to [Seed] format.
                 */
                public data object Expanded : RAW() {
                    override val name: String get() = "RAW/EXPANDED"
                }
            }

            /**
             * DER encoding of `PrivateKeyInfo` (PKCS#8)
             * as defined in [RFC 9881](https://datatracker.ietf.org/doc/html/rfc9881).
             *
             * When decoding, all private key representations (`seed`, `expandedKey` and `both`) are supported.
             * When encoding, the `seed` representation is used, if the seed is available,
             * otherwise the `expandedKey` representation is used.
             */
            public data object DER : Format() {
                override val name: String get() = "DER"
            }

            /**
             * [PEM](https://datatracker.ietf.org/doc/html/rfc7468) encoding of `PrivateKeyInfo` (PKCS#8)
             * as defined in [RFC 9881](https://datatracker.ietf.org/doc/html/rfc9881).
             *
             * The same private key representations as in [DER] format are supported.
             */
            public data object PEM : Format() {
                override val name: String get() = "PEM"
            }
        }
    }
}

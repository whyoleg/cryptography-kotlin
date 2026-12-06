/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*
import kotlinx.io.bytestring.*
import kotlin.jvm.*

/**
 * Stateless Hash-Based Digital Signature Algorithm (SLH-DSA)
 * as defined in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
 *
 * SLH-DSA is a post-quantum digital signature algorithm, which security relies only on the security of hash functions.
 * Compared to [MLDSA], it has small keys, but large signatures and slow signing.
 * By default, signatures are generated in the pure mode (the whole message is signed) with an empty context,
 * using hedged (randomized) signing.
 *
 * ```
 * val keys = provider.get(SLHDSA).keyPairGenerator(SLHDSA.ParameterSet.SHA2_128s).generateKey()
 * val signature = keys.privateKey.signatureGenerator().generateSignature(data)
 * keys.publicKey.signatureVerifier().verifySignature(data, signature)
 * ```
 *
 * The signing can be customized:
 * * `context` – a context string (up to 255 bytes) which binds a signature to a specific application or protocol.
 *   The same context must be used for verification.
 * * `preHashDigest` – when not `null`, the HashSLH-DSA variant is used:
 *   the message is hashed with the given digest before signing.
 *   The same digest must be used for verification.
 * * `deterministic` – when `true`, the deterministic variant of signing is used,
 *   which produces the same signature for the same key, message and context.
 *   The hedged (randomized) variant is recommended unless deterministic signatures are required.
 *
 * For lattice-based post-quantum signatures, see [MLDSA].
 */
@SubclassOptInRequired(CryptographyProviderApi::class)
public interface SLHDSA : CryptographyAlgorithm {
    override val id: CryptographyAlgorithmId<SLHDSA> get() = Companion

    public companion object : CryptographyAlgorithmId<SLHDSA>("SLH-DSA")

    /**
     * Identifies an SLH-DSA parameter set by its standard name.
     *
     * Parameter sets defined in [FIPS 205 Section 11](https://csrc.nist.gov/pubs/fips/205/final)
     * are available as companion properties.
     * Parameter sets with `s` suffix produce smaller signatures, while parameter sets with `f` suffix provide faster signing.
     *
     * A custom parameter set can be created by passing its name directly, but not all providers support all parameter sets.
     */
    @JvmInline
    public value class ParameterSet(public val name: String) {
        override fun toString(): String = name

        public companion object {
            /** SLH-DSA-SHA2-128s, security category 1, small signatures. */
            public val SHA2_128s: ParameterSet get() = ParameterSet("SLH-DSA-SHA2-128s")

            /** SLH-DSA-SHA2-128f, security category 1, fast signing. */
            public val SHA2_128f: ParameterSet get() = ParameterSet("SLH-DSA-SHA2-128f")

            /** SLH-DSA-SHA2-192s, security category 3, small signatures. */
            public val SHA2_192s: ParameterSet get() = ParameterSet("SLH-DSA-SHA2-192s")

            /** SLH-DSA-SHA2-192f, security category 3, fast signing. */
            public val SHA2_192f: ParameterSet get() = ParameterSet("SLH-DSA-SHA2-192f")

            /** SLH-DSA-SHA2-256s, security category 5, small signatures. */
            public val SHA2_256s: ParameterSet get() = ParameterSet("SLH-DSA-SHA2-256s")

            /** SLH-DSA-SHA2-256f, security category 5, fast signing. */
            public val SHA2_256f: ParameterSet get() = ParameterSet("SLH-DSA-SHA2-256f")

            /** SLH-DSA-SHAKE-128s, security category 1, small signatures. */
            public val SHAKE_128s: ParameterSet get() = ParameterSet("SLH-DSA-SHAKE-128s")

            /** SLH-DSA-SHAKE-128f, security category 1, fast signing. */
            public val SHAKE_128f: ParameterSet get() = ParameterSet("SLH-DSA-SHAKE-128f")

            /** SLH-DSA-SHAKE-192s, security category 3, small signatures. */
            public val SHAKE_192s: ParameterSet get() = ParameterSet("SLH-DSA-SHAKE-192s")

            /** SLH-DSA-SHAKE-192f, security category 3, fast signing. */
            public val SHAKE_192f: ParameterSet get() = ParameterSet("SLH-DSA-SHAKE-192f")

            /** SLH-DSA-SHAKE-256s, security category 5, small signatures. */
            public val SHAKE_256s: ParameterSet get() = ParameterSet("SLH-DSA-SHAKE-256s")

            /** SLH-DSA-SHAKE-256f, security category 5, fast signing. */
            public val SHAKE_256f: ParameterSet get() = ParameterSet("SLH-DSA-SHAKE-256f")
        }
    }

    /**
     * Returns a [Decoder] that decodes SLH-DSA public keys of the given [parameterSet]
     * from the specified [PublicKey.Format].
     */
    public fun publicKeyDecoder(parameterSet: ParameterSet): Decoder<PublicKey.Format, PublicKey>

    /**
     * Returns a [Decoder] that decodes SLH-DSA private keys of the given [parameterSet]
     * from the specified [PrivateKey.Format].
     */
    public fun privateKeyDecoder(parameterSet: ParameterSet): Decoder<PrivateKey.Format, PrivateKey>

    /**
     * Returns a [KeyGenerator] that generates SLH-DSA key pairs of the given [parameterSet].
     */
    public fun keyPairGenerator(parameterSet: ParameterSet): KeyGenerator<KeyPair>

    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface KeyPair {
        public val publicKey: PublicKey
        public val privateKey: PrivateKey
    }

    /**
     * An SLH-DSA public key that provides signature verification via [signatureVerifier].
     */
    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface PublicKey : Encodable<PublicKey.Format> {
        /**
         * Returns a [SignatureVerifier] that verifies pure SLH-DSA signatures with an empty context.
         */
        public fun signatureVerifier(): SignatureVerifier

        /**
         * Returns a [SignatureVerifier] that verifies SLH-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashSLH-DSA signatures with the given digest are verified.
         */
        public fun signatureVerifier(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
        ): SignatureVerifier

        /**
         * Returns a [SignatureVerifier] that verifies SLH-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashSLH-DSA signatures with the given digest are verified.
         */
        public fun signatureVerifier(
            context: ByteString,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
        ): SignatureVerifier = signatureVerifier(context.toByteArray(), preHashDigest)

        /**
         * Encoding formats for SLH-DSA public keys.
         */
        public sealed class Format : EncodingFormat {
            final override fun toString(): String = name

            /**
             * Raw public key encoding `PK.seed || PK.root`
             * as defined in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
             */
            public data object RAW : Format() {
                override val name: String get() = "RAW"
            }

            /**
             * DER encoding of `SubjectPublicKeyInfo`
             * as defined in [RFC 9909](https://datatracker.ietf.org/doc/html/rfc9909).
             */
            public data object DER : Format() {
                override val name: String get() = "DER"
            }

            /**
             * [PEM](https://datatracker.ietf.org/doc/html/rfc7468) encoding of `SubjectPublicKeyInfo`
             * as defined in [RFC 9909](https://datatracker.ietf.org/doc/html/rfc9909).
             */
            public data object PEM : Format() {
                override val name: String get() = "PEM"
            }
        }
    }

    /**
     * An SLH-DSA private key that provides signature generation via [signatureGenerator].
     */
    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface PrivateKey : Encodable<PrivateKey.Format>, PublicKeyAccessor<PublicKey> {
        /**
         * Returns a [SignatureGenerator] that generates pure SLH-DSA signatures with an empty context
         * using hedged (randomized) signing.
         */
        public fun signatureGenerator(): SignatureGenerator

        /**
         * Returns a [SignatureGenerator] that generates SLH-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashSLH-DSA signatures with the given digest are generated.
         * When [deterministic] is `true`, deterministic signing is used instead of hedged (randomized) signing.
         */
        public fun signatureGenerator(
            context: ByteArray,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
            deterministic: Boolean = false,
        ): SignatureGenerator

        /**
         * Returns a [SignatureGenerator] that generates SLH-DSA signatures with the given [context].
         * When [preHashDigest] is not `null`, HashSLH-DSA signatures with the given digest are generated.
         * When [deterministic] is `true`, deterministic signing is used instead of hedged (randomized) signing.
         */
        public fun signatureGenerator(
            context: ByteString,
            preHashDigest: CryptographyAlgorithmId<Digest>? = null,
            deterministic: Boolean = false,
        ): SignatureGenerator = signatureGenerator(context.toByteArray(), preHashDigest, deterministic)

        /**
         * Encoding formats for SLH-DSA private keys.
         */
        public sealed class Format : EncodingFormat {
            final override fun toString(): String = name

            /**
             * Raw private key encoding `SK.seed || SK.prf || PK.seed || PK.root`
             * as defined in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
             */
            public data object RAW : Format() {
                override val name: String get() = "RAW"
            }

            /**
             * DER encoding of `PrivateKeyInfo` (PKCS#8)
             * as defined in [RFC 9909](https://datatracker.ietf.org/doc/html/rfc9909).
             */
            public data object DER : Format() {
                override val name: String get() = "DER"
            }

            /**
             * [PEM](https://datatracker.ietf.org/doc/html/rfc7468) encoding of `PrivateKeyInfo` (PKCS#8)
             * as defined in [RFC 9909](https://datatracker.ietf.org/doc/html/rfc9909).
             */
            public data object PEM : Format() {
                override val name: String get() = "PEM"
            }
        }
    }
}

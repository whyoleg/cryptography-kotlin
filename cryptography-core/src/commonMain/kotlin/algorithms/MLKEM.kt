/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.algorithms

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.materials.*
import dev.whyoleg.cryptography.operations.*

/**
 * Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)
 * as defined in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
 *
 * ML-KEM is a post-quantum key encapsulation mechanism: the holder of a public key can generate a fresh shared secret
 * together with its encapsulation (ciphertext), and only the holder of the corresponding private key
 * can recover the same shared secret from the ciphertext.
 *
 * ```
 * val keys = provider.get(MLKEM).keyPairGenerator(MLKEM.ParameterSet.MLKEM768).generateKey()
 * val (sharedSecret, ciphertext) = keys.publicKey.keyEncapsulator().encapsulate()
 * val decapsulatedSecret = keys.privateKey.keyDecapsulator().decapsulate(ciphertext)
 * ```
 *
 * ML-KEM uses implicit rejection: decapsulation of an invalid or tampered ciphertext doesn't fail,
 * but produces a pseudo-random shared secret, which will not match the one produced during encapsulation.
 *
 * The shared secret is 32 bytes and can be used directly as a symmetric key
 * or as input to a key derivation function like [HKDF].
 */
@SubclassOptInRequired(CryptographyProviderApi::class)
public interface MLKEM : CryptographyAlgorithm {
    override val id: CryptographyAlgorithmId<MLKEM> get() = Companion

    public companion object : CryptographyAlgorithmId<MLKEM>("ML-KEM")

    /**
     * ML-KEM parameter sets
     * as defined in [FIPS 203 Section 8](https://csrc.nist.gov/pubs/fips/203/final).
     */
    public enum class ParameterSet {
        /**
         * ML-KEM-512, security category 1.
         */
        MLKEM512,

        /**
         * ML-KEM-768, security category 3. Recommended for general use.
         */
        MLKEM768,

        /**
         * ML-KEM-1024, security category 5.
         */
        MLKEM1024,
    }

    /**
     * Returns a [Decoder] that decodes ML-KEM public keys of the given [parameterSet]
     * from the specified [PublicKey.Format].
     */
    public fun publicKeyDecoder(parameterSet: ParameterSet): Decoder<PublicKey.Format, PublicKey>

    /**
     * Returns a [Decoder] that decodes ML-KEM private keys of the given [parameterSet]
     * from the specified [PrivateKey.Format].
     */
    public fun privateKeyDecoder(parameterSet: ParameterSet): Decoder<PrivateKey.Format, PrivateKey>

    /**
     * Returns a [KeyGenerator] that generates ML-KEM key pairs of the given [parameterSet].
     */
    public fun keyPairGenerator(parameterSet: ParameterSet): KeyGenerator<KeyPair>

    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface KeyPair {
        public val publicKey: PublicKey
        public val privateKey: PrivateKey
    }

    /**
     * An ML-KEM public key (encapsulation key) that provides key encapsulation via [keyEncapsulator].
     */
    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface PublicKey : Encodable<PublicKey.Format> {
        /**
         * Returns a [KeyEncapsulator] that generates shared secrets and their encapsulations.
         */
        public fun keyEncapsulator(): KeyEncapsulator

        /**
         * Encoding formats for ML-KEM public keys.
         */
        public sealed class Format : EncodingFormat {
            final override fun toString(): String = name

            /**
             * Raw encapsulation key encoding
             * as defined in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
             */
            public data object RAW : Format() {
                override val name: String get() = "RAW"
            }

            /**
             * DER encoding of `SubjectPublicKeyInfo`
             * as defined in [RFC 9935](https://datatracker.ietf.org/doc/html/rfc9935).
             */
            public data object DER : Format() {
                override val name: String get() = "DER"
            }

            /**
             * [PEM](https://datatracker.ietf.org/doc/html/rfc7468) encoding of `SubjectPublicKeyInfo`
             * as defined in [RFC 9935](https://datatracker.ietf.org/doc/html/rfc9935).
             */
            public data object PEM : Format() {
                override val name: String get() = "PEM"
            }
        }
    }

    /**
     * An ML-KEM private key (decapsulation key) that provides key decapsulation via [keyDecapsulator].
     */
    @SubclassOptInRequired(CryptographyProviderApi::class)
    public interface PrivateKey : Encodable<PrivateKey.Format>, PublicKeyAccessor<PublicKey> {
        /**
         * Returns a [KeyDecapsulator] that recovers shared secrets from their encapsulations.
         */
        public fun keyDecapsulator(): KeyDecapsulator

        /**
         * Encoding formats for ML-KEM private keys.
         */
        public sealed class Format : EncodingFormat {
            final override fun toString(): String = name

            /**
             * Raw private key encoding.
             */
            public sealed class RAW : Format() {
                /**
                 * Raw 64-byte seed `d || z` from which the key pair is deterministically derived
                 * as defined in [FIPS 203 Algorithm 16](https://csrc.nist.gov/pubs/fips/203/final).
                 *
                 * This is the recommended and most portable private key representation.
                 */
                public companion object Seed : RAW() {
                    override val name: String get() = "RAW"
                }

                /**
                 * Raw expanded decapsulation key encoding
                 * as defined in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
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
             * as defined in [RFC 9935](https://datatracker.ietf.org/doc/html/rfc9935).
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
             * as defined in [RFC 9935](https://datatracker.ietf.org/doc/html/rfc9935).
             *
             * The same private key representations as in [DER] format are supported.
             */
            public data object PEM : Format() {
                override val name: String get() = "PEM"
            }
        }
    }
}

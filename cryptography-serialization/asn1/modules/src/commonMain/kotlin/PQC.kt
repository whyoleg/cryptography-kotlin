/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.serialization.asn1.modules

import dev.whyoleg.cryptography.serialization.asn1.*

// https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
// for all post-quantum algorithms the `parameters` field is absent

// ML-KEM: https://datatracker.ietf.org/doc/html/rfc9935

public val ObjectIdentifier.Companion.MLKEM512: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.4.1")
public val ObjectIdentifier.Companion.MLKEM768: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.4.2")
public val ObjectIdentifier.Companion.MLKEM1024: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.4.3")

// ML-DSA: https://datatracker.ietf.org/doc/html/rfc9881

public val ObjectIdentifier.Companion.MLDSA44: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.17")
public val ObjectIdentifier.Companion.MLDSA65: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.18")
public val ObjectIdentifier.Companion.MLDSA87: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.19")

// SLH-DSA: https://datatracker.ietf.org/doc/html/rfc9909

public val ObjectIdentifier.Companion.SLHDSA_SHA2_128s: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.20")
public val ObjectIdentifier.Companion.SLHDSA_SHA2_128f: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.21")
public val ObjectIdentifier.Companion.SLHDSA_SHA2_192s: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.22")
public val ObjectIdentifier.Companion.SLHDSA_SHA2_192f: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.23")
public val ObjectIdentifier.Companion.SLHDSA_SHA2_256s: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.24")
public val ObjectIdentifier.Companion.SLHDSA_SHA2_256f: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.25")
public val ObjectIdentifier.Companion.SLHDSA_SHAKE_128s: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.26")
public val ObjectIdentifier.Companion.SLHDSA_SHAKE_128f: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.27")
public val ObjectIdentifier.Companion.SLHDSA_SHAKE_192s: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.28")
public val ObjectIdentifier.Companion.SLHDSA_SHAKE_192f: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.29")
public val ObjectIdentifier.Companion.SLHDSA_SHAKE_256s: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.30")
public val ObjectIdentifier.Companion.SLHDSA_SHAKE_256f: ObjectIdentifier get() = ObjectIdentifier("2.16.840.1.101.3.4.3.31")

/**
 * Algorithm identifier for post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA),
 * which is fully determined by the [algorithm] OID and has absent `parameters`.
 */
public class PqcAlgorithmIdentifier(
    override val algorithm: ObjectIdentifier,
) : AlgorithmIdentifier {
    override val parameters: Nothing? get() = null

    override fun equals(other: Any?): Boolean = other is PqcAlgorithmIdentifier && algorithm == other.algorithm
    override fun hashCode(): Int = algorithm.hashCode()
    override fun toString(): String = "PqcAlgorithmIdentifier(algorithm=$algorithm)"
}

internal val PqcObjectIdentifiers: List<ObjectIdentifier>
    get() = listOf(
        ObjectIdentifier.MLKEM512,
        ObjectIdentifier.MLKEM768,
        ObjectIdentifier.MLKEM1024,
        ObjectIdentifier.MLDSA44,
        ObjectIdentifier.MLDSA65,
        ObjectIdentifier.MLDSA87,
        ObjectIdentifier.SLHDSA_SHA2_128s,
        ObjectIdentifier.SLHDSA_SHA2_128f,
        ObjectIdentifier.SLHDSA_SHA2_192s,
        ObjectIdentifier.SLHDSA_SHA2_192f,
        ObjectIdentifier.SLHDSA_SHA2_256s,
        ObjectIdentifier.SLHDSA_SHA2_256f,
        ObjectIdentifier.SLHDSA_SHAKE_128s,
        ObjectIdentifier.SLHDSA_SHAKE_128f,
        ObjectIdentifier.SLHDSA_SHAKE_192s,
        ObjectIdentifier.SLHDSA_SHAKE_192f,
        ObjectIdentifier.SLHDSA_SHAKE_256s,
        ObjectIdentifier.SLHDSA_SHAKE_256f,
    )

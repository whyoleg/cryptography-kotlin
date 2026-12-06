# JDK

The JDK provider wraps Java's built-in [JCA][JCA] and is the default for JVM targets.

!!! note "ProGuard / R8 (desktop JVM)"

    The JDK provider uses Java `ServiceLoader` for auto-discovery. ProGuard on desktop JVM (e.g.
    Compose Desktop) removes the provider classes because they are only referenced by name in
    service descriptor files.
    See [ProGuard / R8 — providers not found](../../getting-started/troubleshooting/proguard-r8.md)
    for the required keep rules.

## Using in your projects

```kotlin
dependencies {
    implementation("dev.whyoleg.cryptography:cryptography-provider-jdk:0.6.0")
}
```

Access via `CryptographyProvider.JDK` (available on JVM targets only).

### Custom Java providers

In addition to this, there is a possibility to create [CryptographyProvider][CryptographyProvider]
from [java.util.Provider](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/security/Provider.html), f.e.
using [BouncyCastle](https://www.bouncycastle.org):

```kotlin
// any other JCA provider could be used
val provider = CryptographyProvider.JDK(BouncyCastleProvider())

// get some algorithm which not supported on a JDK version or platform (in case of Android)
provider.get(SHA512)
```

## Post-quantum algorithms

[ML-KEM](../../primitives/operations/key-encapsulation.md) and
[ML-DSA](../../primitives/operations/digital-signatures.md#post-quantum-signatures)
are available since JDK 24 (JEP 496 and JEP 497) and in recent updates of JDK 17 and JDK 21, where they were backported.
The algorithms are registered only if they are available in JCA.
SLH-DSA is not available via JCA.
To use post-quantum algorithms on older JDKs or SLH-DSA, add the [BouncyCastle provider](bouncycastle.md):
`CryptographyProvider.Default` will fall back to it for algorithms which are not supported by the JDK provider.

JCA has some limitations compared to other providers:

* ML-DSA signing with a non-empty `context` or `preHashDigest` (HashML-DSA) is not supported;
  deterministic signing is supported.
  Use `CryptographyProvider.BouncyCastle` directly when these options are required.
* A private key can be encoded in `RAW.Expanded` format only if it was decoded from the expanded private key
  (via `RAW.Expanded`, `DER` or `PEM` formats), as JCA doesn't allow getting the expanded private key from the seed.
* Getting a public key from an ML-DSA private key decoded from the expanded private key requires
  `cryptography-provider-bouncycastle` dependency (see [BouncyCastle](#bouncycastle)).

When the BouncyCastle JCA provider is used (`cryptography-provider-jdk-bc`),
ML-DSA is available since JDK 11 and ML-KEM since JDK 21 (`javax.crypto.KEM`) with the same limitations.

## Android support

JDK provider is also tested via Android emulator on API level 35.
Supported algorithms on Android highly depend on Android API level and used provider.

For better compatibility, you can use [BouncyCastle](https://www.bouncycastle.org) provider as shown
in [BouncyCastle](#bouncycastle).

## BouncyCastle

Some algorithms or parameters may not be supported by the default JDK provider depending on JDK version
or platform (e.g., Android). The library provides an ability to use [BouncyCastle](https://www.bouncycastle.org)
as the default provider via an additional dependency:

```kotlin
dependencies {
    implementation("dev.whyoleg.cryptography:cryptography-provider-jdk-bc:0.6.0")
}
```

This artifact also includes the standalone [BouncyCastle provider](bouncycastle.md),
which implements algorithms not available via JCA (e.g., scrypt)
and fills JCA gaps of the JDK provider (e.g., getting a public key from a private key).
See [Interaction with the JDK provider](bouncycastle.md#interaction-with-the-jdk-provider) for details.

---

See the [algorithm support tables](../../primitives/operations/index.md) for specific limitations
and [Working with Keys](../../primitives/keys.md#key-formats) for key format restrictions.

[CryptographyProvider]: ../../api/cryptography-core/dev.whyoleg.cryptography/-cryptography-provider/index.html

[JCA]: https://docs.oracle.com/en/java/javase/17/security/java-cryptography-architecture-jca-reference-guide.html

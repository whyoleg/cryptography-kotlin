# BouncyCastle

The BouncyCastle provider is implemented on top of the [BouncyCastle](https://www.bouncycastle.org) lightweight API
and is available for JVM and Android targets.
It doesn't use JCA, so it doesn't require registering BouncyCastle as a `java.security.Provider`.

The provider complements the [JDK](jdk.md) provider: it implements algorithms that are not available via JCA
(e.g., [scrypt](../../primitives/operations/key-derivation.md#scrypt)
and post-quantum algorithms [ML-KEM](../../primitives/operations/key-encapsulation.md),
[ML-DSA and SLH-DSA](../../primitives/operations/digital-signatures.md#post-quantum-signatures) on older JDKs)
and fills JCA gaps of the JDK provider.

## Using in your projects

```kotlin
dependencies {
    implementation("dev.whyoleg.cryptography:cryptography-provider-bouncycastle:0.6.0")
}
```

Access via `CryptographyProvider.BouncyCastle` (available on JVM targets only).

The provider is registered with a lower priority than the JDK provider.
So `CryptographyProvider.Default` uses the JDK provider first and falls back to the BouncyCastle provider
for algorithms the JDK provider doesn't support:

```kotlin
// JDK provider doesn't support scrypt, so the BouncyCastle provider is used
CryptographyProvider.Default.get(Scrypt)
```

The BouncyCastle provider supports all ML-KEM, ML-DSA and SLH-DSA parameter sets and signing options
(context, pre-hash and deterministic signing).

## Interaction with the JDK provider

There are two independent ways to use BouncyCastle with the library, each configured by adding an artifact:

| Artifact                               | Effect                                                                                                                                                       |
|----------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `cryptography-provider-bouncycastle`   | Adds standalone `CryptographyProvider.BouncyCastle` (fallback after JDK) and fills JCA gaps of the JDK provider for **any** JCA `java.security.Provider` used |
| `cryptography-provider-jdk-bc`         | Makes `CryptographyProvider.JDK` use BouncyCastle as the JCA `java.security.Provider`; includes `cryptography-provider-bouncycastle`                         |

JCA gaps currently filled for the JDK provider:

* Getting a public key from a private key for EC, EdDSA, XDH and ML-DSA (`privateKey.getPublicKey()`),
  when the public key is not otherwise available.

No additional configuration is required: the JDK provider discovers these extensions via `ServiceLoader`.

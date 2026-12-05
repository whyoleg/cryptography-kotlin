---
hide:
  - navigation
---

# CHANGELOG

## Unreleased

### Bug fixes

* CryptoKit: verifying a malformed ECDSA signature no longer aborts the whole process
* `tryVerify` returns `false` for malformed signatures (empty, truncated, wrong size, bad DER, values out of range) on all providers,
  instead of throwing provider-specific exceptions
* JDK: `getOrNull` returns `null` for algorithms which are not available in the security provider
* JDK: RSA RAW output is padded when decrypting into a provided array
* JDK: RSA-PSS signature generators and verifiers with SHA3 digests fail on creation on JDK before 17 (where signing and verifying failed with
  `NullPointerException`)
* OpenSSL3: fix AES-CMAC releasing a native handle which it did not own, and RSA cipher functions outliving their keys

### Behavior changes

* Unsupported parameters (curves, digests, sizes) now fail in the method receiving them (decoder, generator, signer, ...), when the provider
  can detect it, instead of failing on first use

## 0.6.0 – Even more algorithms, JWK & PEM, documentation!

> Published 2 Apr 2026

### New algorithms

* **EdDSA** (Ed25519, Ed448) – supported by JDK, OpenSSL, CryptoKit, and WebCrypto providers
* **XDH** (X25519, X448) – supported by JDK, OpenSSL, CryptoKit, and WebCrypto providers
* **ChaCha20-Poly1305** – supported by JDK, OpenSSL, and CryptoKit providers
* **Diffie-Hellman (DH)** – supported by JDK and OpenSSL providers
* **DSA** – supported by JDK and OpenSSL providers
* **AES-CCM** – supported by JDK and OpenSSL providers
* **AES-CFB8** ([#137](https://github.com/whyoleg/cryptography-kotlin/pull/137)), **AES-OFB** and **AES-CFB** (legacy) – supported by JDK,
  OpenSSL and, Apple providers

### General Improvements

* JWK (JSON Web Key) encoding support for RSA, ECDSA, XDH, and EdDSA across JDK, OpenSSL, CryptoKit, and Apple
  providers (in addition to WebCrypto)
* New API to derive a public key from a private key, implemented for all supported algorithms
* Support signing pre-hashed data in ECDSA ([#136](https://github.com/whyoleg/cryptography-kotlin/pull/136))
* New `PemDocument` API with improved performance, popular `PemLabel` definitions, and extensive documentation
* Integrate OpenSSL prebuilt static lib via NativeBuilds ([#131](https://github.com/whyoleg/cryptography-kotlin/pull/131))
* Improve `cryptokit` provider Swift compatibility, as well as introduce a new `dev.whyoleg.cryptography` Gradle plugin to configure the
  linker options in case Xcode is installed in a non-standard location

### Bug fixes

* Fix WebCrypto `EcPrivateKey` import for Safari compatibility ([#124](https://github.com/whyoleg/cryptography-kotlin/issues/124))
* Use `O_CLOEXEC` in `cryptography-random` to prevent file descriptor inheritance on Linux
  ([#138](https://github.com/whyoleg/cryptography-kotlin/issues/138))

### Breaking changes

* Refactored key-related abstractions, introducing interfaces for encoding to support DH parameters more naturally:
    * `dev.whyoleg.cryptography.materials.key.Key` interface was deprecated without replacement
    * `EncodableKey`, `KeyDecoder`, and `KeyFormat` from `dev.whyoleg.cryptography.materials.key` package were replaced by `Encodable`,
      `Decoder` and `EncodingFormat` interfaces in `dev.whyoleg.cryptography.materials` package
    * `dev.whyoleg.cryptography.materials.key.KeyGenerator` was renamed to `dev.whyoleg.cryptography.operations.KeyGenerator`
    * `EC.PrivateKey` and `RSA.PrivateKey` now have generic types `EC.PrivateKey<PublicK>` and `RSA.PrivateKey<PublicK>`
* `AES.IvCipher`, `AES.IvAuthenticatedCipher` and all related IV cipher interfaces were extracted from `AES` and moved
  to `dev.whyoleg.cryptography.operations.*` (e.g. `IvCipher`, `IvAuthenticatedCipher`, `IvEncryptor`, `IvDecryptor`)
* `PemLabel.representation` property was renamed to `PemLabel.value` in the `cryptography-serialization-pem` module
* Simplified `AlgorithmIdentifier` hierarchy by removing `KeyAlgorithmIdentifier` in the ASN.1 module
* Refactored `AlgorithmIdentifierSerializer` for better extensibility and optional parameters support

### Testing improvements

* WebCrypto provider now supports running tests in Safari in addition to Chrome
  ([#124](https://github.com/whyoleg/cryptography-kotlin/issues/124))
* Build Framework/XCFramework for all Apple providers, for all targets

### Documentation improvements

* Comprehensive KDoc documentation for all core APIs: algorithms, operations, and materials
* Reworked the documentation website with a lot of new content!

### Other improvements

* Kotlin 2.2.0 -> 2.3.20
* kotlinx-io 0.8.0 -> 0.9.0
* kotlinx-serialization 1.8.1 -> 1.10.0
* Update the prebuilt OpenSSL version to 3.6.0
* BigInt:
    * introduce magnitude-based and unary operators
* ASN.1:
    * add OIDs and AlgorithmIdentifiers for X25519, X448, Ed25519 and Ed448
    * support optional `publicKey` in `PrivateKeyInfo` (`OneAsymmetricKey`)
    * support DH algorithm and parameter serialization
    * Generalize ECDSA signatures as DSS for both ECDSA and DSA

## 0.5.0 – CryptoKit & optimal providers

> Published 30 Jun 2025

### Features

* New [**CryptoKit**](https://developer.apple.com/documentation/cryptokit/) based provider for all Apple targets, which brings support for
  **AES-GCM** and **ECDH** without requiring to use OpenSSL
* New [**optimal** provider](https://whyoleg.github.io/cryptography-kotlin/providers/#optimal-provider), which allows using preconfigured
  providers for all targets via a single dependency
* New algorithms: RIPEMD160 ([#55](https://github.com/whyoleg/cryptography-kotlin/pull/55)) and
  CMAC ([#69](https://github.com/whyoleg/cryptography-kotlin/pull/69))
* Support for compressed encoding of EC public keys ([#57](https://github.com/whyoleg/cryptography-kotlin/pull/57))
* Support for IV size larger than 12 bytes in AES GCM ([#75](https://github.com/whyoleg/cryptography-kotlin/issues/75))

### Bug fixes

* Fix `verifySignature` declaration in WebCrypto ([#62](https://github.com/whyoleg/cryptography-kotlin/issues/62))
* Fix `AES.keyGenerator` overload resolution ambiguity ([#53](https://github.com/whyoleg/cryptography-kotlin/issues/53))

### Other improvements

* Kotlin 2.0.20 -> 2.2.0
* kotlinx-io 0.5.4 -> 0.8.0
* Update the prebuilt OpenSSL version to 3.5.0 LTS
* Additional EC curves definitions: secp256k1 & brainpool ([#78](https://github.com/whyoleg/cryptography-kotlin/pull/78))
* Improve the implementation around `WebCrypto` JS
  API ([#59](https://github.com/whyoleg/cryptography-kotlin/issues/59) & [#71](https://github.com/whyoleg/cryptography-kotlin/issues/71))
* Introduce an ability to configure
  the [default security provider](https://whyoleg.github.io/cryptography-kotlin/modules/cryptography-provider-jdk/#custom-java-providers)
  for JDK provider and additional dependency to
  use [BouncyCastle](https://www.bouncycastle.org) provider by default
* New
  [CryptographySystem](https://whyoleg.github.io/cryptography-kotlin/api/cryptography-core/dev.whyoleg.cryptography/-cryptography-system/index.html)
  API to configure the default provider, with the ability to work with multiple providers at the same time

## 0.4.0 – Secret derivation, more algorithms, kotlinx-io

> Published 12 Oct 2024

### Features

* Ecliptic curves improvements:
    * Implement ECDH via a new shared secret derivation API
    * Support ECDSA in Apple provider
    * Support both ECDSA signature formats for all providers
    * Added RAW private key encoding (encoding secret value)
    * Added SEC1/RFC5915 private key encoding
* New algorithms:
    * Support for PBKDF2 and HKDF via a new secret derivation API
    * Legacy algorithms supported. Make sure you really need them before use:
        * AES-ECB – JDK name AES/ECB/PKCS1Padding or AES/ECB/NoPadding
        * RSA-PKCS1 (encryption) – JDK name RSA/ECB/PKCS1Padding
        * RSA (encryption) – JDK name RSA/ECB/NoPadding
* IO improvements and kotlinx-io integration:
    * Support `ByteString` in places where `ByteArray` is used
    * Incremental hashing and signature generation/verification via `HashFunction`, `SignFunction` and `VerifyFunction`
    * Support hash/sign/verify over kotlinx-io `Sink` and `Source`
    * Support for streaming encryption/decryption over kotlinx-io `Sink` and `Source`
* Add the ability to use custom IV in AES-GCM ([#38](https://github.com/whyoleg/cryptography-kotlin/pull/38))
* Allow arbitrary key sizes in HMAC

### Breaking changes

* Drop default signature format parameter for ECDSA
* Rename some parameters in algorithms/operations to have better clarity and less noise
* Rename `PEM` and `DER` to `Pem` and `Der` respectively
* Move operations from subpackages to `operations` package
    * `dev.whyoleg.cryptography.operations.hash.Hasher` was moved to `dev.whyoleg.cryptography.operations.Hasher`
    * `dev.whyoleg.cryptography.operations.cipher.*` was moved to `dev.whyoleg.cryptography.operations.*`
    * `dev.whyoleg.cryptography.operations.signature.*` was moved to `dev.whyoleg.cryptography.operations.*`
    * Old declarations are deprecated for removal with `ReplaceWith`
* Move algorithms from subpackages to `algorithms` package
    * `dev.whyoleg.cryptography.algorithms.digest.*` was moved to `dev.whyoleg.cryptography.algorithms.*`
    * `dev.whyoleg.cryptography.algorithms.symmetric.*` was moved to `dev.whyoleg.cryptography.algorithms.*`
    * `dev.whyoleg.cryptography.algorithms.asymmetric.*` was moved to `dev.whyoleg.cryptography.algorithms.*`
    * Old declarations are deprecated for removal with `ReplaceWith`
* `SymmetricKeySize` was deprecated in favor of `AES.Key.Size` properties
* `SignatureVerifier.verifySignature` now throws on invalid signature instead of returning `Boolean`
    * `SignatureVerifier.tryVerifySignature` is introduced for rare cases when graceful handling is needed
* Renamed AES methods with explicitly provided IV from `encrypt(iv)`/`decrypt(iv)` to `encryptWithIv(iv)`/`decryptWithIv(iv)` to be more
  explicit and better distinguish implcit and explict cases
* `CryptographyException` is no longer used: `IllegalStateException` is thrown instead

### Other improvements

* Kotlin 2.0.20
* Update the prebuilt OpenSSL version to 3.3.2
* Improve ASN.1/DER encoding feature coverage:
    * support Context specific tags, both implicit and explicit
    * fully support optional and default properties
    * support Kotlin inline classes
    * add more ASN.1 modules for RSA and EC
* Make `ServiceLoader` usage to be optimized by Android R8

## 0.3.1

> Published 21 May 2024

* Fix concurrency issue in jdk provider ([#26](https://github.com/whyoleg/cryptography-kotlin/pull/26))

## 0.3.0 - Support for ALL targets, new experimental modules

> Published 21 Feb 2024

### New Kotlin targets

* `cryptography-core` and `cryptography-random` modules are now supported for **ALL** Kotlin targets!
* CryptographyRandom implementation for WasmJs and WasmWasi
* WebCrypto provider for WasmJs
* OpenSSL provider now supports **ALL** K/N targets ([#10](https://github.com/whyoleg/cryptography-kotlin/issues/10))
    * new targets: linuxArm64, tvOS*, watchOS*, androidNative*

### New features

* RSA (PSS, OAEP, PKCS1) support in Apple provider ([#12](https://github.com/whyoleg/cryptography-kotlin/issues/12))
* RSA PKCS#1 key encoding support
* New algorithm support: AES-CTR
* Support for explicitly provided IV in AES-CTR and AES-CBC
    * **Note:** these APIs are marked as `DelicateCryptographyApi`,
      and so should be used only when it's really required as they are easy to misuse

### Bug fixes

* Fix mingw linking because of zlib ([#13](https://github.com/whyoleg/cryptography-kotlin/issues/13))

### Breaking changes

* Replace InsecureAlgorithm annotation with DelicateCryptographyApi - API breaking change
* `publicExponent` parameter in RSA `keyPairGenerator` is now of type `BigInt` - both API and ABI breaking change
* RSA key formats are now implemented via `sealed class` instead of `enum` - ABI breaking change

### General improvements

* Kotlin 1.9.22
* Update the prebuilt OpenSSL version to 3.2.0
* Test OpenSSL provider over 3.0, 3.1, 3.2
* A lot of changes and improvements to build, tests and CI configuration

### Experimental features

* Introduce support for BigInt
    * use platform specifics where possible
    * RSA public exponent now works in the same way for all providers
    * all Kotlin targets supported
* Introduce support for PEM encoding/decoding
    * fully common implementation
* Introduce support for ASN.1/DER serialization
    * fully common implementation via [kotlinx.serialization](https://github.com/Kotlin/kotlinx.serialization)

## 0.2.0 - New algorithms, Android integration testing

> Published 5 Sep 2023

### New algorithms

* RSA.PKCS1 (RSAES-PKCS1-v1_5) - supported by JDK, WebCrypto and OpenSSL3 providers #5
* SHA224 - supported by JDK, OpenSSL3 and Apple providers
* SHA3 family - supported by JDK and OpenSSL3 providers

### Testing improvements

* Support running tests with [BouncyCastle](https://www.bouncycastle.org) in addition to default JDK provider
* Support running JDK provider tests on Android emulator with API level 21, 27 and 30
* Add ECDSA with `secp256k1` curve testing (supported by JDK BouncyCastle and OpenSSL3 providers) #4

### General improvements

* Kotlin 1.9.10
* a lot of under the hood changes to improve test coverage and test correctness

### Breaking changes

* providers artifacts and package name changes. F.e. for JDK provider:
    * maven artifact name changed from `cryptography-jdk` to `cryptography-provider-jdk`
    * package name changed from `dev.whyoleg.cryptography.jdk` to `dev.whyoleg.cryptography.providers.jdk`
* several classes and annotation changed package name to `dev.whyoleg.cryptography` to simplify hierarchy:
    * `CryptographyAlgorithm`
    * `CryptographyAlgorithmNotFoundException`
    * `CryptographyProvider`
    * `CryptographyProviderApi`
    * `InsecureAlgorithm`
* simplified JDK provider with custom provider creation
    * `JdkProvider` class removed
    * [`java.security.Provider`](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/security/Provider.html) or it's name can
      be now directly provided in constructor function
        * before: `CryptographyProvider.JDK(JdkProvider.Instance(BouncyCastleProvider()))`
          or `CryptographyProvider.JDK(JdkProvider.Name("BC"))`
        * now: `CryptographyProvider.JDK(BouncyCastleProvider())` or `CryptographyProvider.JDK("BC")`

## 0.1.0 - First release

> Published 23 Mar 2023

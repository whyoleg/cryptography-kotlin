# WebCrypto

The WebCrypto provider wraps the [W3C WebCrypto API][WebCrypto] and is the default for JS and WASM targets.

!!! note "Suspend functions only"

    The WebCrypto API is asynchronous by default. Because of this, the WebCrypto provider only supports
    `suspend` functions. Calling `Blocking` variants (e.g., `encryptBlocking()`, `generateKeyBlocking()`)
    will throw an exception.

## Using in your projects

```kotlin
dependencies {
    implementation("dev.whyoleg.cryptography:cryptography-provider-webcrypto:0.6.0")
}
```

Access via `CryptographyProvider.WebCrypto` (available on js, wasmJs targets).

## Post-quantum algorithms

[ML-KEM](../../primitives/operations/key-encapsulation.md) and
[ML-DSA](../../primitives/operations/digital-signatures.md#post-quantum-signatures)
are defined in the [Modern Algorithms in the Web Cryptography API][WebCryptoModernAlgorithms] draft specification,
which is implemented in Node.js 24.7+ (as an experimental feature) and in Chromium-based browsers
(ML-KEM-512 is not supported by Chromium).
The algorithms and parameter sets are available only if the runtime supports them (detected via `SubtleCrypto.supports`).
SLH-DSA is not available via WebCrypto.

WebCrypto has some limitations compared to other providers:

* ML-DSA signing with `preHashDigest` (HashML-DSA) and deterministic signing are not supported;
  signing with a `context` is supported.
* Private keys can't be encoded or decoded in `RAW.Expanded` format,
  and `DER`/`PEM` private keys must contain the seed.

---

See the [algorithm support tables](../../primitives/operations/index.md) for specific limitations
and [Working with Keys](../../primitives/keys.md#key-formats) for key format restrictions.

[CryptographyProvider]: ../../api/cryptography-core/dev.whyoleg.cryptography/-cryptography-provider/index.html

[WebCrypto]: https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API

[WebCryptoModernAlgorithms]: https://wicg.github.io/webcrypto-modern-algos/

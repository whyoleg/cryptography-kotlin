# Key Encapsulation

A key encapsulation mechanism (KEM) allows two parties to establish a shared secret using a public key.
The sender *encapsulates* a fresh random shared secret with the recipient's public key, producing a ciphertext.
The recipient *decapsulates* the ciphertext with their private key and recovers the same shared secret.

Unlike [key agreement](key-agreement.md), only the recipient needs a key pair, and the sender transmits the ciphertext.
ML-KEM is a post-quantum KEM which is designed to be secure against attacks by quantum computers.

!!! note "Assumed imports"

    ```kotlin
    import dev.whyoleg.cryptography.*
    import dev.whyoleg.cryptography.algorithms.*

    val provider = CryptographyProvider.Default
    ```

## Basic Usage

```kotlin
val mlkem = provider.get(MLKEM)

// Step 1: The recipient generates a key pair and publishes the public key
val recipientKeyPair = mlkem.keyPairGenerator(MLKEM.ParameterSet.MLKEM768).generateKey()
val recipientPublicKey = recipientKeyPair.publicKey

// Step 2: The sender encapsulates a fresh shared secret with the recipient's public key
val (senderSharedSecret, ciphertext) = recipientPublicKey.keyEncapsulator().encapsulate()

// Step 3: The sender transmits the ciphertext to the recipient (over the network, etc.)

// Step 4: The recipient decapsulates the ciphertext and recovers the same shared secret
val recipientSharedSecret = recipientKeyPair.privateKey.keyDecapsulator().decapsulate(ciphertext)

println(senderSharedSecret == recipientSharedSecret) // true
```

Both [`keyEncapsulator`][KeyEncapsulator] and [`keyDecapsulator`][KeyDecapsulator] return reusable objects.
Every encapsulation produces a new random shared secret and ciphertext.

ML-KEM decapsulation never fails for a ciphertext of the correct size: an invalid or modified ciphertext
results in a different, pseudo-random shared secret (so-called *implicit rejection*).
The mismatch is detected only when the shared secret is used, for example, when decryption with a derived key fails.

!!! tip "Deriving keys from the shared secret"

    The ML-KEM shared secret is 32 uniformly random bytes and can be used directly as a symmetric key.
    When multiple keys are needed, or the secret should be bound to a protocol context,
    pass it through a key derivation function like HKDF (see [Key Derivation](key-derivation.md)).

## Parameter Sets

| Parameter set | Security category | Public key | Ciphertext | Shared secret |
|---------------|-------------------|------------|------------|---------------|
| ML-KEM-512    | 1                 | 800 bytes  | 768 bytes  | 32 bytes      |
| ML-KEM-768    | 3                 | 1184 bytes | 1088 bytes | 32 bytes      |
| ML-KEM-1024   | 5                 | 1568 bytes | 1568 bytes | 32 bytes      |

ML-KEM-768 is the recommended default.

## Key Formats

Public keys support `RAW` (the encapsulation key), `DER` and `PEM` (`SubjectPublicKeyInfo`, [RFC 9935]) formats.

Private keys support:

- `RAW` -- the 64-byte seed from which the key pair is derived (recommended)
- `RAW.Expanded` -- the expanded decapsulation key as defined in FIPS 203
- `DER` and `PEM` -- `PrivateKeyInfo` (PKCS#8, [RFC 9935]); when decoding, the seed, expanded key, or both are accepted

A private key decoded from the expanded format can't be encoded in `RAW` format, as the seed can't be recovered from it.

## Supported Algorithms

--8<-- "operations/key-encapsulation.md"

[KeyEncapsulator]: ../../api/cryptography-core/dev.whyoleg.cryptography.operations/-key-encapsulator/index.html

[KeyDecapsulator]: ../../api/cryptography-core/dev.whyoleg.cryptography.operations/-key-decapsulator/index.html

[RFC 9935]: https://datatracker.ietf.org/doc/html/rfc9935

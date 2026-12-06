# CLAUDE.md

Agent-specific guidance for working with this repository. For full project documentation, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Quick Reference

- **Build all**: `just build`
- **Build module**: `just build core` or `just build provider-jdk`
- **Test JDK**: `just test-provider-jdk`
- **Test with filter**: `just test-provider-jdk "*AesGcm*"`
- **All commands**: `just --list` or see [CONTRIBUTING.md](CONTRIBUTING.md)

## Decision-Making Priorities

When implementing features, prioritize in this order:

1. **API consistency** - Follow existing patterns exactly
2. **Completeness** - Implement for all applicable providers
3. **Performance** - Optimize where it matters
4. **Simplicity** - Keep code simple, but not at the cost of above

## Provider Conventions

- **JDK provider is pure JCA**: never reference BouncyCastle classes from `cryptography-provider-jdk`.
  JCA gaps (e.g. deriving a public key from a private key) are filled via the `JdkExtension` SPI (ServiceLoader),
  implemented by `cryptography-provider-bouncycastle`.
- **BouncyCastle provider** (`cryptography-provider-bouncycastle`) uses only BC lightweight API (no JCA) and is registered
  as a fallback after JDK (priority 200). Algorithms not available via JCA go there (e.g. scrypt).
- **Provider `getOrNull` caches**: `ConcurrentHashMap` can't store `null`, so unsupported branches must `return null`.
  Algorithms which depend on the JDK version (e.g. ML-KEM/ML-DSA since JDK 24, backported to recent JDK 17/21 updates) are registered only if JCA services are available,
  so `CryptographyProvider.Default` falls back to BouncyCastle.
- **PQC key encoding**: ML-KEM/ML-DSA/SLH-DSA `DER`/`PEM` keys are encoded via `cryptography-provider-base` helpers
  (`encodeLatticePrivateKeyInfo`, `wrapSubjectPublicKeyInfo`, `wrapPrivateKeyInfo`) instead of provider encoders,
  so output is identical across providers (ML-KEM/ML-DSA PKCS#8 is written seed-only).
- **Testvectors with big outputs** (keys, signatures) are compared via `sha256Hex` from the shared tests module
  (pure Kotlin), as not every provider under test supports digests (e.g. BouncyCastle).

## Workflow for Changes

1. **Explore** - Understand existing code, look at similar algorithms/APIs
2. **Plan** - Design the approach before implementing
3. **Implement** - Follow existing patterns
4. **Test** - All test types required for new algorithms (default, compatibility, testvectors)
5. **Document** - Update `docs/` if user-facing
6. **Do not commit** - Leave commits to the user

## Keeping Documentation Updated

When you discover new information during a session, proactively update the relevant documentation:

| Discovery                         | Update            |
|-----------------------------------|-------------------|
| New pattern or convention         | `CLAUDE.md`       |
| Build/test command or workflow    | `CONTRIBUTING.md` |
| User-facing feature or API        | `docs/`           |
| Provider limitation or capability | `docs/providers/` |

Ask before making documentation changes if unsure whether the information is project-specific or session-specific.

## Links

- [CONTRIBUTING.md](CONTRIBUTING.md) - Full reference: project overview, architecture, build commands, test commands, development workflow
- [docs/](docs/) - Library documentation
- [docs/providers/](docs/providers/) - Provider-specific documentation and support matrices

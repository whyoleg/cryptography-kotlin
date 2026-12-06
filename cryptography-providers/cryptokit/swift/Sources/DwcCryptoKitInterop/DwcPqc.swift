import CryptoKit
import Foundation

// Post-quantum algorithms are available in CryptoKit since iOS 26.0, macOS 26.0, tvOS 26.0 and watchOS 26.0,
// and require Swift 6.2 (Xcode 26) to compile.
// Keys are stored as closures, so `@objc` classes don't reference types which are not available on older OS versions.

@objc public class DwcPqc: NSObject {
    @objc public static func isAvailable() -> Bool {
        #if compiler(>=6.2)
            if #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) {
                return true
            }
        #endif
        return false
    }
}

@objc public enum DwcMlKemParameterSet: Int {
    case mlkem768, mlkem1024
}

@objc public enum DwcMlDsaParameterSet: Int {
    case mldsa65, mldsa87
}

@objc public class DwcKemEncapsulationResult: NSObject {
    @objc public let sharedSecret: Data
    @objc public let ciphertext: Data

    internal init(sharedSecret: Data, ciphertext: Data) {
        self.sharedSecret = sharedSecret
        self.ciphertext = ciphertext
    }
}

@objc public class DwcMlKemPublicKey: NSObject {
    private let rawRepresentationFn: () -> Data
    private let encapsulateFn: () throws -> DwcKemEncapsulationResult

    internal init(
        rawRepresentation: @escaping () -> Data,
        encapsulate: @escaping () throws -> DwcKemEncapsulationResult
    ) {
        self.rawRepresentationFn = rawRepresentation
        self.encapsulateFn = encapsulate
    }

    @objc public static func decodeRaw(
        parameterSet: DwcMlKemParameterSet,
        rawRepresentation: NSData
    ) throws -> DwcMlKemPublicKey {
        #if compiler(>=6.2)
            guard #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) else {
                throw DwcCryptoKitError.unavailableOSVersion
            }
            switch parameterSet {
            case .mlkem768:
                return wrap(try MLKEM768.PublicKey(rawRepresentation: rawRepresentation as Data))
            case .mlkem1024:
                return wrap(try MLKEM1024.PublicKey(rawRepresentation: rawRepresentation as Data))
            }
        #else
            throw DwcCryptoKitError.unavailableOSVersion
        #endif
    }

    @objc public func rawRepresentation() -> Data { rawRepresentationFn() }

    @objc public func encapsulate() throws -> DwcKemEncapsulationResult { try encapsulateFn() }
}

@objc public class DwcMlKemPrivateKey: NSObject {
    private let seedRepresentationFn: () -> Data
    private let publicKeyFn: () -> DwcMlKemPublicKey
    private let decapsulateFn: (Data) throws -> Data

    internal init(
        seedRepresentation: @escaping () -> Data,
        publicKey: @escaping () -> DwcMlKemPublicKey,
        decapsulate: @escaping (Data) throws -> Data
    ) {
        self.seedRepresentationFn = seedRepresentation
        self.publicKeyFn = publicKey
        self.decapsulateFn = decapsulate
    }

    @objc public static func generate(
        parameterSet: DwcMlKemParameterSet
    ) throws -> DwcMlKemPrivateKey {
        #if compiler(>=6.2)
            guard #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) else {
                throw DwcCryptoKitError.unavailableOSVersion
            }
            switch parameterSet {
            case .mlkem768: return wrap(try MLKEM768.PrivateKey())
            case .mlkem1024: return wrap(try MLKEM1024.PrivateKey())
            }
        #else
            throw DwcCryptoKitError.unavailableOSVersion
        #endif
    }

    @objc public static func decodeSeed(
        parameterSet: DwcMlKemParameterSet,
        seedRepresentation: NSData
    ) throws -> DwcMlKemPrivateKey {
        #if compiler(>=6.2)
            guard #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) else {
                throw DwcCryptoKitError.unavailableOSVersion
            }
            switch parameterSet {
            case .mlkem768:
                return wrap(try MLKEM768.PrivateKey(seedRepresentation: seedRepresentation as Data, publicKey: nil))
            case .mlkem1024:
                return wrap(try MLKEM1024.PrivateKey(seedRepresentation: seedRepresentation as Data, publicKey: nil))
            }
        #else
            throw DwcCryptoKitError.unavailableOSVersion
        #endif
    }

    @objc public func seedRepresentation() -> Data { seedRepresentationFn() }

    @objc public func publicKey() -> DwcMlKemPublicKey { publicKeyFn() }

    @objc public func decapsulate(ciphertext: NSData) throws -> Data { try decapsulateFn(ciphertext as Data) }
}

@objc public class DwcMlDsaPublicKey: NSObject {
    private let rawRepresentationFn: () -> Data
    private let verifyFn: (Data, Data, Data) -> Bool

    internal init(
        rawRepresentation: @escaping () -> Data,
        verify: @escaping (Data, Data, Data) -> Bool
    ) {
        self.rawRepresentationFn = rawRepresentation
        self.verifyFn = verify
    }

    @objc public static func decodeRaw(
        parameterSet: DwcMlDsaParameterSet,
        rawRepresentation: NSData
    ) throws -> DwcMlDsaPublicKey {
        #if compiler(>=6.2)
            guard #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) else {
                throw DwcCryptoKitError.unavailableOSVersion
            }
            switch parameterSet {
            case .mldsa65:
                return wrap(try MLDSA65.PublicKey(rawRepresentation: rawRepresentation as Data))
            case .mldsa87:
                return wrap(try MLDSA87.PublicKey(rawRepresentation: rawRepresentation as Data))
            }
        #else
            throw DwcCryptoKitError.unavailableOSVersion
        #endif
    }

    @objc public func rawRepresentation() -> Data { rawRepresentationFn() }

    // empty context is equivalent to no context (FIPS 204)
    @objc public func verify(
        signature: NSData,
        message: NSData,
        context: NSData
    ) -> Bool {
        verifyFn(signature as Data, message as Data, context as Data)
    }
}

@objc public class DwcMlDsaPrivateKey: NSObject {
    private let seedRepresentationFn: () -> Data
    private let publicKeyFn: () -> DwcMlDsaPublicKey
    private let signFn: (Data, Data) throws -> Data

    internal init(
        seedRepresentation: @escaping () -> Data,
        publicKey: @escaping () -> DwcMlDsaPublicKey,
        sign: @escaping (Data, Data) throws -> Data
    ) {
        self.seedRepresentationFn = seedRepresentation
        self.publicKeyFn = publicKey
        self.signFn = sign
    }

    @objc public static func generate(
        parameterSet: DwcMlDsaParameterSet
    ) throws -> DwcMlDsaPrivateKey {
        #if compiler(>=6.2)
            guard #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) else {
                throw DwcCryptoKitError.unavailableOSVersion
            }
            switch parameterSet {
            case .mldsa65: return wrap(try MLDSA65.PrivateKey())
            case .mldsa87: return wrap(try MLDSA87.PrivateKey())
            }
        #else
            throw DwcCryptoKitError.unavailableOSVersion
        #endif
    }

    @objc public static func decodeSeed(
        parameterSet: DwcMlDsaParameterSet,
        seedRepresentation: NSData
    ) throws -> DwcMlDsaPrivateKey {
        #if compiler(>=6.2)
            guard #available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *) else {
                throw DwcCryptoKitError.unavailableOSVersion
            }
            switch parameterSet {
            case .mldsa65:
                return wrap(try MLDSA65.PrivateKey(seedRepresentation: seedRepresentation as Data, publicKey: nil))
            case .mldsa87:
                return wrap(try MLDSA87.PrivateKey(seedRepresentation: seedRepresentation as Data, publicKey: nil))
            }
        #else
            throw DwcCryptoKitError.unavailableOSVersion
        #endif
    }

    @objc public func seedRepresentation() -> Data { seedRepresentationFn() }

    @objc public func publicKey() -> DwcMlDsaPublicKey { publicKeyFn() }

    // empty context is equivalent to no context (FIPS 204)
    @objc public func sign(
        message: NSData,
        context: NSData
    ) throws -> Data {
        try signFn(message as Data, context as Data)
    }
}

#if compiler(>=6.2)
    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func sharedSecretData(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLKEM768.PublicKey) -> DwcMlKemPublicKey {
        DwcMlKemPublicKey(
            rawRepresentation: { key.rawRepresentation },
            encapsulate: {
                let result = try key.encapsulate()
                return DwcKemEncapsulationResult(
                    sharedSecret: sharedSecretData(result.sharedSecret),
                    ciphertext: result.encapsulated
                )
            }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLKEM1024.PublicKey) -> DwcMlKemPublicKey {
        DwcMlKemPublicKey(
            rawRepresentation: { key.rawRepresentation },
            encapsulate: {
                let result = try key.encapsulate()
                return DwcKemEncapsulationResult(
                    sharedSecret: sharedSecretData(result.sharedSecret),
                    ciphertext: result.encapsulated
                )
            }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLKEM768.PrivateKey) -> DwcMlKemPrivateKey {
        DwcMlKemPrivateKey(
            seedRepresentation: { key.seedRepresentation },
            publicKey: { wrap(key.publicKey) },
            decapsulate: { sharedSecretData(try key.decapsulate($0)) }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLKEM1024.PrivateKey) -> DwcMlKemPrivateKey {
        DwcMlKemPrivateKey(
            seedRepresentation: { key.seedRepresentation },
            publicKey: { wrap(key.publicKey) },
            decapsulate: { sharedSecretData(try key.decapsulate($0)) }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLDSA65.PublicKey) -> DwcMlDsaPublicKey {
        DwcMlDsaPublicKey(
            rawRepresentation: { key.rawRepresentation },
            verify: { signature, message, context in
                key.isValidSignature(signature, for: message, context: context)
            }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLDSA87.PublicKey) -> DwcMlDsaPublicKey {
        DwcMlDsaPublicKey(
            rawRepresentation: { key.rawRepresentation },
            verify: { signature, message, context in
                key.isValidSignature(signature, for: message, context: context)
            }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLDSA65.PrivateKey) -> DwcMlDsaPrivateKey {
        DwcMlDsaPrivateKey(
            seedRepresentation: { key.seedRepresentation },
            publicKey: { wrap(key.publicKey) },
            sign: { message, context in try key.signature(for: message, context: context) }
        )
    }

    @available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, *)
    private func wrap(_ key: MLDSA87.PrivateKey) -> DwcMlDsaPrivateKey {
        DwcMlDsaPrivateKey(
            seedRepresentation: { key.seedRepresentation },
            publicKey: { wrap(key.publicKey) },
            sign: { message, context in try key.signature(for: message, context: context) }
        )
    }
#endif

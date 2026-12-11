import Foundation
import LocalAuthentication
import Security

public enum IosSiliconTier: String {
    case secureEnclave = "Apple Secure Enclave Silicon"
    case simulatorKeychain = "Keychain Enclave (Simulator)"
}

public struct ProvisionedIosSecrets {
    public let k0Base64: String
    public let k1Base64: String
    public let kbioBase64: String?
    public let tier: IosSiliconTier
}

public enum EnclaveCustodyError: Error {
    case entropyFailure
    case keyGenerationFailed
    case encryptionFailed
    case unwrapFailed
    case ioFailure
}

/// Manages non-exportable Apple Secure Enclave `secp256r1` ECIES keys (`k0`, `k1`, `kbio`)
/// wrapping 32-byte hardware secrets into backup-excluded Application Support files.
///
/// Counter-Forensic Invariants:
/// - `kSecAttrTokenIDSecureEnclave` (with Simulator fallback only on `targetEnvironment(simulator)`)
/// - `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` & `kSecAttrSynchronizable = false`
/// - `[.privateKeyUsage]` WITHOUT `.userPresence` on `k0` and `k1` so normal passphrase unlock
///   never triggers a Face ID / Touch ID prompt.
/// - Explicit `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` gates the
///   Biometric Honey-Trap button.
/// - `rotateAliasToChaff` executes `SecItemDelete` + chaff wrap overwrite + fresh silicon key mint.
public final class SecureEnclaveCustody {

    public static let tagK0 = "org.stronghold.vault.k0"
    public static let tagK1 = "org.stronghold.vault.k1"
    public static let tagKbio = "org.stronghold.vault.kbio"

    private static let fileK0 = "k0.wrap"
    private static let fileK1 = "k1.wrap"
    private static let fileKbio = "kbio.wrap"
    private static let eciesAlgorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    private let enclaveDirectory: URL

    public init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let rootDir = appSupport.appendingPathComponent("StrongHold", isDirectory: true)
        let dir = rootDir.appendingPathComponent("enclave", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
        )
        Self.excludeFromBackup(url: rootDir)
        Self.excludeFromBackup(url: dir)
        self.enclaveDirectory = dir
    }

    public func storageRootPath() -> String {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let rootDir = appSupport.appendingPathComponent("StrongHold", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: rootDir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
        )
        Self.excludeFromBackup(url: rootDir)
        return rootDir.path
    }

    public func detectSiliconTier() -> IosSiliconTier {
        #if targetEnvironment(simulator)
        return .simulatorKeychain
        #else
        return .secureEnclave
        #endif
    }

    public func isBiometricTrapConfigured() -> Bool {
        let wrapURL = enclaveDirectory.appendingPathComponent(Self.fileKbio)
        return FileManager.default.fileExists(atPath: wrapURL.path) && loadPrivateKey(tag: Self.tagKbio) != nil
    }

    public func provisionSecrets(armBiometricTrap: Bool) throws -> ProvisionedIosSecrets {
        var k0Bytes = try mintAndWrapFreshSecret(tag: Self.tagK0, fileName: Self.fileK0)
        var k1Bytes = try mintAndWrapFreshSecret(tag: Self.tagK1, fileName: Self.fileK1)

        var kbioBase64: String? = nil
        if armBiometricTrap {
            var kbioBytes = try mintAndWrapFreshSecret(tag: Self.tagKbio, fileName: Self.fileKbio)
            kbioBase64 = kbioBytes.base64EncodedString()
            Self.zeroizeData(&kbioBytes)
        } else {
            _ = deleteKeyAndShredWrap(tag: Self.tagKbio, fileName: Self.fileKbio)
        }

        let k0B64 = k0Bytes.base64EncodedString()
        let k1B64 = k1Bytes.base64EncodedString()
        Self.zeroizeData(&k0Bytes)
        Self.zeroizeData(&k1Bytes)

        return ProvisionedIosSecrets(
            k0Base64: k0B64,
            k1Base64: k1B64,
            kbioBase64: kbioBase64,
            tier: detectSiliconTier()
        )
    }

    public func unwrapSlotSecretsBase64() -> (String?, String?) {
        var k0 = unwrapSecret(tag: Self.tagK0, fileName: Self.fileK0)
        var k1 = unwrapSecret(tag: Self.tagK1, fileName: Self.fileK1)
        let k0B64 = k0?.base64EncodedString()
        let k1B64 = k1?.base64EncodedString()
        if k0 != nil { Self.zeroizeData(&k0!) }
        if k1 != nil { Self.zeroizeData(&k1!) }
        return (k0B64, k1B64)
    }

    /// Invokes genuine iOS Face ID / Touch ID (`LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`)
    /// ONLY when the user explicitly taps the Biometric Honey-Trap button, then unwraps `kbio`.
    public func evaluateBiometricHoneyTrap(completion: @escaping (Result<String, Error>) -> Void) {
        let context = LAContext()
        context.localizedFallbackTitle = "Use Passphrase"
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            completion(.failure(authError ?? EnclaveCustodyError.unwrapFailed))
            return
        }

        context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: "Unlock StrongHold"
        ) { [weak self] success, error in
            guard let self = self, success else {
                completion(.failure(error ?? EnclaveCustodyError.unwrapFailed))
                return
            }
            guard var raw = self.unwrapSecret(tag: Self.tagKbio, fileName: Self.fileKbio) else {
                completion(.failure(EnclaveCustodyError.unwrapFailed))
                return
            }
            let b64 = raw.base64EncodedString()
            Self.zeroizeData(&raw)
            completion(.success(b64))
        }
    }

    /// Irreversible Silicon-First Duress Destruction:
    /// Deletes `k0` (`0`) or `k1` (`1`) from Secure Enclave via `SecItemDelete`, verifies
    /// `errSecSuccess` or `errSecItemNotFound` and absence of the key BEFORE overwriting its
    /// wrapped blob with CSPRNG chaff and minting a fresh Secure Enclave replacement chaff key.
    @discardableResult
    public func rotateAliasToChaff(aliasIndex: Int) -> Bool {
        let target: (String, String)
        switch aliasIndex {
        case 0:
            target = (Self.tagK0, Self.fileK0)
        case 1:
            target = (Self.tagK1, Self.fileK1)
        default:
            return false
        }
        guard deleteKeyAndShredWrap(tag: target.0, fileName: target.1) else {
            return false
        }
        guard var chaff = try? mintAndWrapFreshSecret(tag: target.0, fileName: target.1) else {
            return false
        }
        Self.zeroizeData(&chaff)
        return loadPrivateKey(tag: target.0) != nil
    }

    // MARK: - Internal Secure Enclave ECIES Operations

    private func mintAndWrapFreshSecret(tag: String, fileName: String) throws -> Data {
        guard deleteKeyOnly(tag: tag) else {
            throw EnclaveCustodyError.keyGenerationFailed
        }
        let privateKey = try createHardwareKey(tag: tag)
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              SecKeyIsAlgorithmSupported(publicKey, .encrypt, Self.eciesAlgorithm) else {
            throw EnclaveCustodyError.keyGenerationFailed
        }

        var secret = try Self.randomBytes(count: 32)
        if secret.allSatisfy({ $0 == 0 }) {
            secret[0] = 0x7A
        }

        var cfErr: Unmanaged<CFError>?
        guard let cipherData = SecKeyCreateEncryptedData(
            publicKey,
            Self.eciesAlgorithm,
            secret as CFData,
            &cfErr
        ) as Data? else {
            Self.zeroizeData(&secret)
            throw EnclaveCustodyError.encryptionFailed
        }

        let targetURL = enclaveDirectory.appendingPathComponent(fileName)
        try writeSyncedExcludedFromBackup(data: cipherData, to: targetURL)
        return secret
    }

    private func unwrapSecret(tag: String, fileName: String) -> Data? {
        let targetURL = enclaveDirectory.appendingPathComponent(fileName)
        guard let cipherData = try? Data(contentsOf: targetURL),
              let privateKey = loadPrivateKey(tag: tag),
              SecKeyIsAlgorithmSupported(privateKey, .decrypt, Self.eciesAlgorithm) else {
            return nil
        }

        var cfErr: Unmanaged<CFError>?
        guard let plainData = SecKeyCreateDecryptedData(
            privateKey,
            Self.eciesAlgorithm,
            cipherData as CFData,
            &cfErr
        ) as Data?, plainData.count == 32 else {
            return nil
        }
        return plainData
    }

    private func createHardwareKey(tag: String) throws -> SecKey {
        let tagData = Data(tag.utf8)

        #if !targetEnvironment(simulator)
        var acErr: Unmanaged<CFError>?
        // Explicitly [.privateKeyUsage] WITHOUT .userPresence so passphrase unlock never triggers Face ID
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &acErr
        ) else {
            throw EnclaveCustodyError.keyGenerationFailed
        }
        let enclaveAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrSynchronizable as String: false,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessControl as String: accessControl,
                kSecAttrSynchronizable as String: false
            ]
        ]
        var keyErr: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(enclaveAttributes as CFDictionary, &keyErr) else {
            throw EnclaveCustodyError.keyGenerationFailed
        }
        return key
        #else
        // Fallback strictly for iOS Simulator (which lacks physical Secure Enclave silicon)
        let fallbackAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrSynchronizable as String: false,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAttrSynchronizable as String: false
            ]
        ]
        var simErr: Unmanaged<CFError>?
        guard let simKey = SecKeyCreateRandomKey(fallbackAttributes as CFDictionary, &simErr) else {
            throw EnclaveCustodyError.keyGenerationFailed
        }
        return simKey
        #endif
    }

    private func loadPrivateKey(tag: String) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrSynchronizable as String: false,
            kSecReturnRef as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let keyObj = item else {
            return nil
        }
        return (keyObj as! SecKey)
    }

    @discardableResult
    private func deleteKeyOnly(tag: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            return false
        }
        return loadPrivateKey(tag: tag) == nil
    }

    @discardableResult
    private func deleteKeyAndShredWrap(tag: String, fileName: String) -> Bool {
        guard deleteKeyOnly(tag: tag) else {
            return false
        }
        let url = enclaveDirectory.appendingPathComponent(fileName)
        if FileManager.default.fileExists(atPath: url.path) {
            if let chaff = try? Self.randomBytes(count: 160) {
                try? writeSyncedExcludedFromBackup(data: chaff, to: url)
            }
            try? FileManager.default.removeItem(at: url)
        }
        return true
    }

    private func writeSyncedExcludedFromBackup(data: Data, to url: URL) throws {
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        let fd = open(url.path, O_RDWR)
        if fd >= 0 {
            _ = fsync(fd)
            close(fd)
        }
        Self.excludeFromBackup(url: url)
    }

    private static func excludeFromBackup(url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    public static func randomBytes(count: Int) throws -> Data {
        var data = Data(count: count)
        let res = data.withUnsafeMutableBytes { rawBuf -> Int32 in
            guard let base = rawBuf.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard res == errSecSuccess else {
            throw EnclaveCustodyError.entropyFailure
        }
        return data
    }

    public static func zeroizeData(_ data: inout Data) {
        data.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            memset(base, 0, rawBuf.count)
        }
    }
}

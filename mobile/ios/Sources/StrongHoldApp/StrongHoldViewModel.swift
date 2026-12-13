import CryptoKit
import CStrongHoldFfi
import Foundation
import PDFKit
import SwiftUI
import UIKit
import UniformTypeIdentifiers

public enum IosVaultItemKind: String, Codable, CaseIterable, Identifiable {
    case note = "note"
    case credential = "credential"
    case photo = "photo"
    case document = "document"

    public var id: String { rawValue }

    public var displayLabel: String {
        switch self {
        case .note: return "Notes"
        case .credential: return "Secrets"
        case .photo: return "Photos"
        case .document: return "Files"
        }
    }

    public var systemIcon: String {
        switch self {
        case .note: return "doc.text.fill"
        case .credential: return "key.fill"
        case .photo: return "photo.fill"
        case .document: return "doc.richtext.fill"
        }
    }
}

public struct FfiVaultStatus: Codable, Equatable {
    public var initialized: Bool
    public var unlocked: Bool
    public var duress_pending: Bool?
    public var item_count: Int
    public var quick_drop_available: Bool
    public var pq_kem_fingerprint_hex: String?
    public var pq_kem_public_key_b64: String?

    public static let empty = FfiVaultStatus(
        initialized: false,
        unlocked: false,
        duress_pending: false,
        item_count: 0,
        quick_drop_available: false,
        pq_kem_fingerprint_hex: nil,
        pq_kem_public_key_b64: nil
    )
}

public struct FfiHardwareDirective: Codable, Equatable {
    public let action: String
    public let alias_index: UInt8?
    public let op_id: String?
}

public struct FfiItemSummary: Codable, Identifiable, Equatable {
    public let id: String
    public let kind: IosVaultItemKind
    public let title: String
    public let subtitle: String
    public let tags: [String]
    public let mime_type: String
    public let size_bytes: UInt64
    public let created_at_unix: UInt64
    public let updated_at_unix: UInt64
    public let source_delete_pending: Bool?
    public let revision_tag: String?
}

public struct FfiResponse: Codable {
    public let ok: Bool
    public let error: String?
    public let duress_pending: Bool?
    public let status: FfiVaultStatus?
    public let hardware_directive: FfiHardwareDirective?
    public let items: [FfiItemSummary]?
    public let item: FfiItemSummary?
    public let payload_b64: String?
    public let archive_b64: String?
    public let imported_count: Int?
    public let stream_id: String?
    public let stream_blake3_hex: String?
    public let chunk_count: Int?
    public let preview_b64: String?
    public let blake3_hex: String?
    public let bytes_written: UInt64?

    nonisolated static func failure(_ error: String, duressPending: Bool = false) -> FfiResponse {
        FfiResponse(
            ok: false,
            error: error,
            duress_pending: duressPending,
            status: nil,
            hardware_directive: nil,
            items: nil,
            item: nil,
            payload_b64: nil,
            archive_b64: nil,
            imported_count: nil,
            stream_id: nil,
            stream_blake3_hex: nil,
            chunk_count: nil,
            preview_b64: nil,
            blake3_hex: nil,
            bytes_written: nil
        )
    }
}

public struct IosCredentialPayload: Codable, Equatable {
    public var username: String
    public var secret: String
    public var url: String
    public var notes: String

    public init(username: String = "", secret: String = "", url: String = "", notes: String = "") {
        self.username = username
        self.secret = secret
        self.url = url
        self.notes = notes
    }

    public func toData() -> Data {
        (try? JSONEncoder().encode(self)) ?? Data()
    }

    nonisolated public static func fromData(_ data: Data) -> IosCredentialPayload {
        if let decoded = try? JSONDecoder().decode(IosCredentialPayload.self, from: data) {
            return decoded
        }
        let rawText = String(data: data, encoding: .utf8) ?? ""
        return IosCredentialPayload(username: "", secret: rawText, url: "", notes: "")
    }
}

public enum ActiveIosItemDetail: Identifiable {
    case note(summary: FfiItemSummary, body: String)
    case credential(summary: FfiItemSummary, payload: IosCredentialPayload)
    case photo(summary: FfiItemSummary, image: UIImage?, byteCount: Int)
    case document(summary: FfiItemSummary, pdf: PDFDocument?, textSummary: String)
    case largeFile(summary: FfiItemSummary, chunkCount: Int, headerPreview: String, verifiedBlake3Hex: String?)

    public var id: String {
        switch self {
        case .note(let s, _),
             .credential(let s, _),
             .photo(let s, _, _),
             .document(let s, _, _),
             .largeFile(let s, _, _, _):
            return s.id
        }
    }

    public var summary: FfiItemSummary {
        switch self {
        case .note(let s, _),
             .credential(let s, _),
             .photo(let s, _, _),
             .document(let s, _, _),
             .largeFile(let s, _, _, _):
            return s
        }
    }
}

/// In-memory `FileDocument` wrapper for exporting `.shvault` post-quantum archives with `0` temp files.
public struct ShVaultArchiveDocument: FileDocument {
    public static var readableContentTypes: [UTType] { [.data, .item] }
    public var archiveData: Data

    public init(archiveData: Data) {
        self.archiveData = archiveData
    }

    public init(configuration: ReadConfiguration) throws {
        self.archiveData = configuration.file.regularFileContents ?? Data()
    }

    public func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: archiveData)
    }
}

/// Zeroizing C-ABI bridge into `libstronghold_ffi.a`.
enum StrongHoldFfiClient {
    nonisolated static func dispatch(_ payload: [String: Any]) -> FfiResponse {
        guard let reqData = try? JSONSerialization.data(withJSONObject: payload, options: []),
              let reqStr = String(data: reqData, encoding: .utf8) else {
            return FfiResponse.failure("json_encode_error")
        }

        let outPtr: UnsafeMutablePointer<CChar>? = reqStr.withCString { cStr in
            stronghold_dispatch_json(cStr)
        }
        return decodeOwnedResponseString(outPtr)
    }

    nonisolated static func streamWriteChunk(streamId: String, data: Data) -> FfiResponse {
        let outPtr: UnsafeMutablePointer<CChar>? = streamId.withCString { sidPtr in
            data.withUnsafeBytes { rawBuf in
                let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return stronghold_stream_write_chunk(sidPtr, basePtr, data.count)
            }
        }
        return decodeOwnedResponseString(outPtr)
    }

    nonisolated static func streamWriteChunk(streamId: String, bytes: UnsafePointer<UInt8>, length: Int) -> FfiResponse {
        guard length >= 0 else { return FfiResponse.failure("invalid_chunk_len") }
        let outPtr: UnsafeMutablePointer<CChar>? = streamId.withCString { sidPtr in
            stronghold_stream_write_chunk(sidPtr, bytes, length)
        }
        return decodeOwnedResponseString(outPtr)
    }

    nonisolated static func readItemChunk(itemId: String, chunkIndex: UInt32) -> Data? {
        var outBuf: UnsafeMutablePointer<UInt8>? = nil
        var outLen: Int = 0
        let rc: Int32 = itemId.withCString { idPtr in
            stronghold_read_item_chunk(idPtr, chunkIndex, &outBuf, &outLen)
        }
        guard rc == 0 else {
            if let validBuf = outBuf, outLen > 0 {
                stronghold_free_buffer(validBuf, outLen)
            }
            return nil
        }
        defer {
            if let validBuf = outBuf, outLen > 0 {
                stronghold_free_buffer(validBuf, outLen)
            }
        }
        guard let validBuf = outBuf, outLen > 0 else {
            return Data()
        }
        return Data(bytes: validBuf, count: outLen)
    }

    nonisolated private static func decodeOwnedResponseString(_ outPtr: UnsafeMutablePointer<CChar>?) -> FfiResponse {
        guard let validPtr = outPtr else {
            return FfiResponse.failure("null_ffi_response")
        }
        defer {
            stronghold_free_string(validPtr)
        }

        let len = strlen(validPtr)
        let replyData = Data(bytes: validPtr, count: len)
        if let parsed = try? JSONDecoder().decode(FfiResponse.self, from: replyData) {
            return parsed
        }
        return FfiResponse.failure("json_decode_error")
    }
}

@MainActor
public final class StrongHoldViewModel: ObservableObject {

    nonisolated public static let maxStreamFileBytes: UInt64 = 2 * 1024 * 1024 * 1024 // 2 GiB
    nonisolated public static let maxPhotoExifBytes: UInt64 = 64 * 1024 * 1024 // 64 MiB
    nonisolated public static let maxInRamPreviewBytes: UInt64 = 48 * 1024 * 1024 // 48 MiB
    nonisolated private static let streamBufferSize: Int = 1024 * 1024 // 1 MiB reusable buffer

    @Published public private(set) var ready: Bool = false
    @Published public private(set) var busy: Bool = false
    @Published public private(set) var status: FfiVaultStatus = .empty
    @Published public private(set) var siliconTier: IosSiliconTier = .secureEnclave
    @Published public private(set) var biometricTrapArmed: Bool = false

    @Published public var searchQuery: String = ""
    @Published public var selectedCategory: IosVaultItemKind? = nil
    @Published public private(set) var items: [FfiItemSummary] = []
    @Published public var activeDetail: ActiveIosItemDetail? = nil
    @Published public private(set) var verifyingIntegrity: Bool = false

    @Published public private(set) var transferLabel: String? = nil
    @Published public private(set) var transferProgress: Double? = nil

    @Published public private(set) var clipboardCountdownSec: Int = 0
    @Published public var exportDocument: ShVaultArchiveDocument? = nil
    @Published public var isShowingFileExporter: Bool = false
    @Published public var pendingStreamExportURL: URL? = nil
    @Published public var isShowingStreamFileExporter: Bool = false

    @Published public var transientMessage: String? = nil
    @Published public var errorMessage: String? = nil

    public var isTransferOrVerifyActive: Bool {
        transferLabel != nil || verifyingIntegrity
    }

    private let enclave = SecureEnclaveCustody()
    private weak var privacyShield: SplashBoardPrivacyShield? = nil
    private var uiEpoch: UInt64 = 0
    private var clipboardTask: Task<Void, Never>? = nil
    private var streamExportTask: Task<Void, Never>? = nil
    private var activeStreamExportOpId: UUID? = nil
    private var pendingStreamExportOpDir: URL? = nil
    private var pendingStreamExportSummary: (String, UInt64)? = nil
    private var hasActiveCopiedSecret: Bool = false

    public init() {
        bootstrap()
    }

    public func attachPrivacyShield(_ shield: SplashBoardPrivacyShield) {
        self.privacyShield = shield
    }

    public func beginSystemFilePickerGrace() {
        privacyShield?.beginSystemFilePickerGrace()
    }

    public func endSystemFilePickerGrace() {
        privacyShield?.endSystemFilePickerGrace()
    }

    public func handleDocumentPickerCancelled() {
        endSystemFilePickerGrace()
    }

    private func bootstrap() {
        let startEpoch = self.uiEpoch
        let rootPath = enclave.storageRootPath()
        let tier = enclave.detectSiliconTier()
        let bioArmed = enclave.isBiometricTrapConfigured()
        let enclaveRef = self.enclave

        Task {
            let res = await Task.detached(priority: .userInitiated) {
                Self.shredAndClearExportStaging(rootPath: rootPath)
                let (k0, k1) = enclaveRef.unwrapSlotSecretsBase64()
                var initReq: [String: Any] = [
                    "cmd": "init_storage",
                    "storage_root": rootPath
                ]
                if let k0 = k0 { initReq["hw_k0_b64"] = k0 }
                if let k1 = k1 { initReq["hw_k1_b64"] = k1 }

                var initRes = StrongHoldFfiClient.dispatch(initReq)
                if initRes.hardware_directive?.action == "rotate_alias_to_chaff" {
                    guard let idx = initRes.hardware_directive?.alias_index,
                          let opId = initRes.hardware_directive?.op_id,
                          !opId.isEmpty else {
                        stronghold_zeroize_now()
                        return FfiResponse.failure("duress_op_id_required", duressPending: true)
                    }
                    guard enclaveRef.rotateAliasToChaff(aliasIndex: Int(idx)) else {
                        stronghold_zeroize_now()
                        return FfiResponse.failure("silicon_key_destroy_failed", duressPending: true)
                    }
                    let confirmed = StrongHoldFfiClient.dispatch([
                        "cmd": "confirm_duress_shred",
                        "op_id": opId
                    ])
                    if confirmed.ok {
                        initRes = confirmed
                    } else {
                        stronghold_zeroize_now()
                        return confirmed
                    }
                }
                return initRes
            }.value

            self.siliconTier = tier
            self.biometricTrapArmed = bioArmed
            self.ready = true
            guard self.uiEpoch == startEpoch else {
                stronghold_zeroize_now()
                return
            }
            self.status = res.status ?? .empty
            if !res.ok {
                self.errorMessage = res.error
            }
        }
    }

    public func dismissBanner() {
        transientMessage = nil
        errorMessage = nil
    }

    public func lockAndZeroizeImmediate() {
        uiEpoch &+= 1
        let startEpoch = uiEpoch
        stronghold_zeroize_now()
        streamExportTask?.cancel()
        streamExportTask = nil
        activeStreamExportOpId = nil
        pendingStreamExportOpDir = nil
        cleanupStreamExportStaging()
        scrubClipboardImmediate()
        activeDetail = nil
        items = []
        searchQuery = ""
        selectedCategory = nil
        exportDocument = nil
        isShowingFileExporter = false
        pendingStreamExportURL = nil
        pendingStreamExportSummary = nil
        isShowingStreamFileExporter = false
        busy = false
        verifyingIntegrity = false
        transferLabel = nil
        transferProgress = nil
        biometricTrapArmed = enclave.isBiometricTrapConfigured()
        status.unlocked = false
        status.item_count = 0
        status.pq_kem_fingerprint_hex = nil
        status.pq_kem_public_key_b64 = nil

        Task.detached { [weak self] in
            let st = StrongHoldFfiClient.dispatch(["cmd": "status"])
            if let s = st.status {
                await MainActor.run {
                    guard let self = self, self.uiEpoch == startEpoch else { return }
                    self.status = s
                }
            }
        }
    }

    public func provisionVault(
        primaryPassphrase: String,
        duressPassphrase: String?,
        armBiometricTrap: Bool,
        seedSampleDecoy: Bool
    ) {
        guard primaryPassphrase.count >= 4 else {
            errorMessage = "Primary passphrase must be at least 4 characters."
            return
        }
        if let dp = duressPassphrase, !dp.isEmpty, dp == primaryPassphrase {
            errorMessage = "Duress passphrase must differ from Primary passphrase."
            return
        }

        let startEpoch = self.uiEpoch
        busy = true
        errorMessage = nil
        let enclaveRef = self.enclave
        let lowRam = ProcessInfo.processInfo.physicalMemory <= 4_294_967_296

        Task {
            let outcome: (FfiResponse, IosSiliconTier?, [FfiItemSummary]) = await Task.detached(priority: .userInitiated) {
                guard let secrets = try? enclaveRef.provisionSecrets(armBiometricTrap: armBiometricTrap) else {
                    return (FfiResponse.failure("secure_enclave_provision_failed"), nil, [])
                }

                var req: [String: Any] = [
                    "cmd": "provision",
                    "primary_passphrase": primaryPassphrase,
                    "arm_biometric_duress": armBiometricTrap,
                    "seed_sample_decoy": seedSampleDecoy,
                    "hw_k0_b64": secrets.k0Base64,
                    "hw_k1_b64": secrets.k1Base64,
                    "low_ram_mode": lowRam,
                    "fast_test_kdf": false
                ]
                if let dp = duressPassphrase, !dp.isEmpty {
                    req["duress_passphrase"] = dp
                }
                if let bio = secrets.kbioBase64 {
                    req["bio_hw_b64"] = bio
                }

                let res = StrongHoldFfiClient.dispatch(req)
                let listed = res.ok
                    ? (StrongHoldFfiClient.dispatch(["cmd": "list_items", "query": ""]).items ?? [])
                    : []
                return (res, secrets.tier, listed)
            }.value

            guard self.uiEpoch == startEpoch else {
                stronghold_zeroize_now()
                return
            }
            self.busy = false
            if outcome.0.ok, let st = outcome.0.status {
                if let t = outcome.1 {
                    self.siliconTier = t
                }
                self.biometricTrapArmed = armBiometricTrap
                self.status = st
                self.items = outcome.2
            } else {
                self.errorMessage = outcome.0.error ?? "Provisioning failed."
            }
        }
    }

    public func unlockWithPassphrase(_ passphrase: String) {
        guard !passphrase.isEmpty else {
            errorMessage = "Enter vault passphrase."
            return
        }
        let startEpoch = self.uiEpoch
        busy = true
        errorMessage = nil
        transientMessage = nil
        let enclaveRef = self.enclave

        Task {
            let (res, listed) = await Task.detached(priority: .userInitiated) {
                let (k0, k1) = enclaveRef.unwrapSlotSecretsBase64()
                var req: [String: Any] = [
                    "cmd": "unlock_passphrase",
                    "passphrase": passphrase
                ]
                if let k0 = k0 { req["hw_k0_b64"] = k0 }
                if let k1 = k1 { req["hw_k1_b64"] = k1 }

                var unlockRes = StrongHoldFfiClient.dispatch(req)
                if unlockRes.ok {
                    if unlockRes.hardware_directive?.action == "rotate_alias_to_chaff" {
                        guard let idx = unlockRes.hardware_directive?.alias_index,
                              let opId = unlockRes.hardware_directive?.op_id,
                              !opId.isEmpty else {
                            stronghold_zeroize_now()
                            return (FfiResponse.failure("duress_op_id_required", duressPending: true), [FfiItemSummary]())
                        }
                        // Two-phase silicon-first duress: verify Secure Enclave deletion FIRST,
                        // then immediately dispatch `confirm_duress_shred` to shred flash & open Decoy.
                        guard enclaveRef.rotateAliasToChaff(aliasIndex: Int(idx)) else {
                            stronghold_zeroize_now()
                            return (FfiResponse.failure("silicon_key_destroy_failed", duressPending: true), [FfiItemSummary]())
                        }
                        unlockRes = StrongHoldFfiClient.dispatch([
                            "cmd": "confirm_duress_shred",
                            "op_id": opId
                        ])
                        guard unlockRes.ok else {
                            stronghold_zeroize_now()
                            return (unlockRes, [FfiItemSummary]())
                        }
                    }
                    let items = StrongHoldFfiClient.dispatch(["cmd": "list_items", "query": ""]).items ?? []
                    return (unlockRes, items)
                }
                return (unlockRes, [FfiItemSummary]())
            }.value

            guard self.uiEpoch == startEpoch else {
                stronghold_zeroize_now()
                return
            }
            self.busy = false
            if res.ok, let st = res.status {
                self.status = st
                self.items = listed
                self.searchQuery = ""
                self.selectedCategory = nil
            } else {
                self.errorMessage = "Authentication failed."
            }
        }
    }

    /// Invoked strictly when the user taps "Unlock with Face ID / Biometrics".
    /// Evaluates `LAContext(.deviceOwnerAuthenticationWithBiometrics)`, rotates the Primary Secure Enclave
    /// key to chaff, executes cryptographic erasure of Primary blocks, and opens the Decoy Vault with zero panic UI.
    public func triggerBiometricHoneyTrap() {
        errorMessage = nil
        transientMessage = nil
        let enclaveRef = self.enclave

        enclaveRef.evaluateBiometricHoneyTrap { [weak self] outcome in
            guard let self = self else { return }
            switch outcome {
            case .failure:
                break
            case .success(let bioB64):
                Task { @MainActor in
                    let startEpoch = self.uiEpoch
                    let (duressRes, listed) = await Task.detached(priority: .userInitiated) {
                        let (k0, k1) = enclaveRef.unwrapSlotSecretsBase64()
                        var duressReq: [String: Any] = [
                            "cmd": "trigger_biometric_duress",
                            "bio_hw_b64": bioB64
                        ]
                        if let k0 = k0 { duressReq["hw_k0_b64"] = k0 }
                        if let k1 = k1 { duressReq["hw_k1_b64"] = k1 }

                        var res = StrongHoldFfiClient.dispatch(duressReq)
                        if res.ok {
                            if res.hardware_directive?.action == "rotate_alias_to_chaff" {
                                guard let idx = res.hardware_directive?.alias_index,
                                      let opId = res.hardware_directive?.op_id,
                                      !opId.isEmpty else {
                                    stronghold_zeroize_now()
                                    return (FfiResponse.failure("duress_op_id_required", duressPending: true), [FfiItemSummary]())
                                }
                                guard enclaveRef.rotateAliasToChaff(aliasIndex: Int(idx)) else {
                                    stronghold_zeroize_now()
                                    return (FfiResponse.failure("silicon_key_destroy_failed", duressPending: true), [FfiItemSummary]())
                                }
                                res = StrongHoldFfiClient.dispatch([
                                    "cmd": "confirm_duress_shred",
                                    "op_id": opId
                                ])
                                guard res.ok else {
                                    stronghold_zeroize_now()
                                    return (res, [FfiItemSummary]())
                                }
                            }
                            let items = StrongHoldFfiClient.dispatch(["cmd": "list_items", "query": ""]).items ?? []
                            return (res, items)
                        }
                        return (res, [FfiItemSummary]())
                    }.value

                    guard self.uiEpoch == startEpoch else {
                        stronghold_zeroize_now()
                        return
                    }
                    if duressRes.ok, let st = duressRes.status {
                        self.status = st
                        self.items = listed
                        self.searchQuery = ""
                        self.selectedCategory = nil
                    } else {
                        self.errorMessage = "Authentication failed."
                    }
                }
            }
        }
    }

    public func submitQuickDropNote(title: String, body: String, tagsCsv: String) {
        let data = Data(body.utf8)
        submitQuickDropData(
            kind: .note,
            title: title.isEmpty ? "Quick-Drop Note" : title,
            subtitle: "Sealed via ML-KEM-768 + X25519",
            tags: Self.parseTags(tagsCsv),
            mimeType: "text/markdown",
            rawData: data
        )
    }

    public func submitQuickDropFileURL(_ url: URL, asPhoto: Bool) {
        let startEpoch = self.uiEpoch
        let kind: IosVaultItemKind = asPhoto ? .photo : .document
        let mime = asPhoto ? "image/jpeg" : Self.mimeForURL(url)
        let subtitle = asPhoto ? "EXIF-Stripped PQ Quick-Drop" : "PQ Quick-Drop File"

        busy = true
        errorMessage = nil
        transientMessage = nil
        transferProgress = nil
        transferLabel = "Preparing PQ Quick-Drop stream..."

        Task {
            let res = await self.streamSecurityScopedURL(
                url: url,
                kind: kind,
                title: url.lastPathComponent,
                subtitle: subtitle,
                tags: ["quick-drop"],
                mimeType: mime,
                lockedQuickDrop: true,
                startEpoch: startEpoch
            )
            guard startEpoch == self.uiEpoch else { return }
            self.busy = false
            self.transferLabel = nil
            self.transferProgress = nil
            if res.ok {
                if let st = res.status { self.status = st }
                self.transientMessage = "Sealed into locked vault via ML-KEM-768 + X25519."
            } else {
                self.errorMessage = res.error ?? "Quick-Drop failed."
            }
        }
    }

    public func submitQuickDropData(
        kind: IosVaultItemKind,
        title: String,
        subtitle: String,
        tags: [String],
        mimeType: String,
        rawData: Data
    ) {
        let b64 = rawData.base64EncodedString()
        dispatchQuickDropBase64(
            kind: kind,
            title: title,
            subtitle: subtitle,
            tags: tags,
            mimeType: mimeType,
            payloadB64: b64
        )
    }

    private func dispatchQuickDropBase64(
        kind: IosVaultItemKind,
        title: String,
        subtitle: String,
        tags: [String],
        mimeType: String,
        payloadB64: String
    ) {
        let startEpoch = self.uiEpoch
        busy = true
        errorMessage = nil
        Task {
            let res = await Task.detached(priority: .userInitiated) {
                StrongHoldFfiClient.dispatch([
                    "cmd": "quick_drop",
                    "kind": kind.rawValue,
                    "title": title,
                    "subtitle": subtitle,
                    "tags": tags,
                    "mime_type": mimeType,
                    "payload_b64": payloadB64
                ])
            }.value
            guard startEpoch == self.uiEpoch else { return }
            self.busy = false
            if res.ok {
                if let st = res.status { self.status = st }
                self.transientMessage = "Sealed into locked vault via ML-KEM-768 + X25519."
            } else {
                self.errorMessage = res.error ?? "Quick-Drop failed."
            }
        }
    }

    public func refreshItems() {
        guard status.unlocked else { return }
        let startEpoch = uiEpoch
        let q = searchQuery
        let cat = selectedCategory
        Task {
            let res = await Task.detached(priority: .userInitiated) {
                var req: [String: Any] = ["cmd": "list_items", "query": q]
                if let c = cat { req["kind"] = c.rawValue }
                return StrongHoldFfiClient.dispatch(req)
            }.value
            guard self.uiEpoch == startEpoch, self.status.unlocked else { return }
            if res.ok {
                self.items = res.items ?? []
                if let st = res.status { self.status = st }
            }
        }
    }

    public func saveNote(id: String?, title: String, subtitle: String, tagsCsv: String, body: String) {
        saveItemData(
            id: id,
            kind: .note,
            title: title.trimmingCharacters(in: .whitespaces).isEmpty ? "Untitled Note" : title,
            subtitle: subtitle,
            tags: Self.parseTags(tagsCsv),
            mimeType: "text/markdown",
            data: Data(body.utf8)
        )
    }

    public func saveCredential(id: String?, title: String, tagsCsv: String, credential: IosCredentialPayload) {
        saveItemData(
            id: id,
            kind: .credential,
            title: title.trimmingCharacters(in: .whitespaces).isEmpty ? "Untitled Secret" : title,
            subtitle: credential.username.isEmpty ? credential.url : credential.username,
            tags: Self.parseTags(tagsCsv),
            mimeType: "application/json",
            data: credential.toData()
        )
    }

    public func importPhotoData(_ data: Data, suggestedName: String = "Imported Photo.jpg") {
        saveItemData(
            id: nil,
            kind: .photo,
            title: suggestedName,
            subtitle: "RAM EXIF/GPS Stripped",
            tags: [],
            mimeType: "image/jpeg",
            data: data
        )
    }

    public func importDocumentURL(_ url: URL) {
        let startEpoch = self.uiEpoch
        let mime = Self.mimeForURL(url)
        let q = searchQuery
        let cat = selectedCategory

        busy = true
        errorMessage = nil
        transientMessage = nil
        transferProgress = nil
        transferLabel = "Preparing encrypted stream..."

        Task {
            let streamRes = await self.streamSecurityScopedURL(
                url: url,
                kind: .document,
                title: url.lastPathComponent,
                subtitle: mime,
                tags: [],
                mimeType: mime,
                lockedQuickDrop: false,
                startEpoch: startEpoch
            )
            guard startEpoch == self.uiEpoch else { return }
            var listRes: FfiResponse? = nil
            if streamRes.ok {
                listRes = await Task.detached(priority: .userInitiated) {
                    var listReq: [String: Any] = ["cmd": "list_items", "query": q]
                    if let c = cat { listReq["kind"] = c.rawValue }
                    return StrongHoldFfiClient.dispatch(listReq)
                }.value
            }

            guard startEpoch == self.uiEpoch else { return }
            self.busy = false
            self.transferLabel = nil
            self.transferProgress = nil
            if streamRes.ok {
                self.activeDetail = nil
                self.items = listRes?.items ?? self.items
                if let st = listRes?.status ?? streamRes.status { self.status = st }
                self.transientMessage = "Encrypted file saved via constant-RAM streaming."
            } else {
                self.errorMessage = streamRes.error ?? "Failed to import file."
            }
        }
    }

    private func saveItemData(
        id: String?,
        kind: IosVaultItemKind,
        title: String,
        subtitle: String,
        tags: [String],
        mimeType: String,
        data: Data
    ) {
        let startEpoch = self.uiEpoch
        let b64 = data.base64EncodedString()

        busy = true
        errorMessage = nil
        let q = searchQuery
        let cat = selectedCategory

        Task {
            let (putRes, listRes) = await Task.detached(priority: .userInitiated) {
                var req: [String: Any] = [
                    "cmd": "put_item",
                    "kind": kind.rawValue,
                    "title": title,
                    "subtitle": subtitle,
                    "tags": tags,
                    "mime_type": mimeType,
                    "payload_b64": b64
                ]
                if let existingId = id, !existingId.isEmpty {
                    req["id"] = existingId
                }
                let p = StrongHoldFfiClient.dispatch(req)
                var listReq: [String: Any] = ["cmd": "list_items", "query": q]
                if let c = cat { listReq["kind"] = c.rawValue }
                let l = StrongHoldFfiClient.dispatch(listReq)
                return (p, l)
            }.value

            guard startEpoch == self.uiEpoch else { return }
            self.busy = false
            if putRes.ok {
                self.activeDetail = nil
                self.items = listRes.items ?? []
                if let st = listRes.status ?? putRes.status { self.status = st }
                self.transientMessage = "Encrypted item saved."
            } else {
                self.errorMessage = putRes.error ?? "Failed to save item."
            }
        }
    }

    public func openItemDetail(id: String) {
        let startEpoch = self.uiEpoch
        busy = true
        errorMessage = nil
        Task {
            let detail: ActiveIosItemDetail? = await Task.detached(priority: .userInitiated) {
                let metaRes = StrongHoldFfiClient.dispatch(["cmd": "get_item_meta", "id": id])
                guard metaRes.ok, let summary = metaRes.item else {
                    return nil
                }
                let chunkCount = metaRes.chunk_count ?? 0

                if summary.size_bytes > Self.maxInRamPreviewBytes {
                    var previewData = metaRes.preview_b64.flatMap { Data(base64Encoded: $0) } ?? Data()
                    defer {
                        SecureEnclaveCustody.zeroizeData(&previewData)
                    }
                    let headerPreview = Self.formatLargeHeaderPreview(
                        previewData,
                        totalBytes: summary.size_bytes
                    )
                    return .largeFile(
                        summary: summary,
                        chunkCount: chunkCount,
                        headerPreview: headerPreview,
                        verifiedBlake3Hex: nil
                    )
                }

                let expectedBytes = Int(summary.size_bytes)
                var rawData = Data(capacity: expectedBytes)
                defer {
                    SecureEnclaveCustody.zeroizeData(&rawData)
                }

                for idx in 0..<chunkCount {
                    guard var chunkData = StrongHoldFfiClient.readItemChunk(
                        itemId: id,
                        chunkIndex: UInt32(idx)
                    ) else {
                        return nil
                    }
                    rawData.append(chunkData)
                    SecureEnclaveCustody.zeroizeData(&chunkData)
                }
                guard rawData.count == expectedBytes else {
                    return nil
                }

                switch summary.kind {
                case .note:
                    let text = String(data: rawData, encoding: .utf8) ?? ""
                    return .note(summary: summary, body: text)
                case .credential:
                    return .credential(summary: summary, payload: IosCredentialPayload.fromData(rawData))
                case .photo:
                    let uiImg = UIImage(data: rawData)
                    return .photo(summary: summary, image: uiImg, byteCount: rawData.count)
                case .document:
                    let isPdf = rawData.starts(with: Data("%PDF-".utf8))
                        || summary.mime_type.lowercased() == "application/pdf"
                        || summary.title.lowercased().hasSuffix(".pdf")
                    if isPdf, let pdfDoc = PDFDocument(data: rawData) {
                        return .document(summary: summary, pdf: pdfDoc, textSummary: "")
                    }
                    return .document(summary: summary, pdf: nil, textSummary: Self.formatTextOrHex(rawData))
                }
            }.value

            guard self.uiEpoch == startEpoch else { return }
            self.busy = false
            if let d = detail {
                self.activeDetail = d
            } else {
                self.errorMessage = "Unable to decrypt item in RAM."
            }
        }
    }

    public func verifyLargeItemIntegrity(id: String) {
        let startEpoch = self.uiEpoch
        verifyingIntegrity = true
        transferProgress = nil
        transferLabel = "Verifying 100% XChaCha20-Poly1305 AEAD pages & BLAKE3-256..."
        errorMessage = nil
        Task {
            let res = await Task.detached(priority: .userInitiated) {
                StrongHoldFfiClient.dispatch([
                    "cmd": "verify_item_integrity",
                    "id": id
                ])
            }.value

            guard self.uiEpoch == startEpoch else { return }
            self.verifyingIntegrity = false
            self.transferLabel = nil
            self.transferProgress = nil
            if res.ok, let digest = res.blake3_hex {
                if case .largeFile(let summary, let chunkCount, let headerPreview, _) = self.activeDetail,
                   summary.id == id {
                    self.activeDetail = .largeFile(
                        summary: summary,
                        chunkCount: chunkCount,
                        headerPreview: headerPreview,
                        verifiedBlake3Hex: digest
                    )
                }
                self.transientMessage = "Verified 100% XChaCha20-Poly1305 AEAD pages & BLAKE3-256 integrity."
            } else {
                self.errorMessage = res.error ?? "Integrity verification failed."
            }
        }
    }

    /// Streams decrypted `4 MiB` chunks (`StrongHoldFfiClient.readItemChunk`) into a backup-excluded,
    /// `FileProtectionType.complete` per-operation `export-staging/<UUID>/stronghold-export.<ext>`
    /// local staging file using `<= 4 MiB` RAM so files up to `2 GiB` can be exported cleanly on iOS
    /// via `UIDocumentPickerViewController`, shredding and deleting only that operation's `<UUID>`
    /// subdirectory on completion, cancellation, or error (while lock/wipe and startup shred the
    /// entire `export-staging` tree).
    public func streamExportItemToDocumentPicker(
        id: String,
        onReadyForPicker: @escaping () -> Void = {}
    ) {
        streamExportTask?.cancel()
        if let prevOpDir = pendingStreamExportOpDir {
            pendingStreamExportOpDir = nil
            pendingStreamExportURL = nil
            pendingStreamExportSummary = nil
            isShowingStreamFileExporter = false
            Self.shredAndRemoveItem(prevOpDir)
        }

        let opId = UUID()
        let opIdString = opId.uuidString
        activeStreamExportOpId = opId
        let startEpoch = self.uiEpoch
        busy = true
        errorMessage = nil
        transientMessage = nil
        transferProgress = 0.0
        transferLabel = "Preparing decrypted stream export..."
        let rootPath = enclave.storageRootPath()
        let opStagingDir = Self.exportOperationStagingDirectory(rootPath: rootPath, operationId: opIdString)

        streamExportTask = Task {
            let outcome: Result<(URL, String, UInt64), NSError> = await Task.detached(priority: .userInitiated) { [weak self] in
                let metaRes = StrongHoldFfiClient.dispatch(["cmd": "get_item_meta", "id": id])
                guard metaRes.ok, let summary = metaRes.item else {
                    return .failure(NSError(
                        domain: "StrongHold",
                        code: 1,
                        userInfo: [NSLocalizedDescriptionKey: metaRes.error ?? "Unable to read item metadata."]
                    ))
                }
                let chunkCount = metaRes.chunk_count ?? 0
                let totalBytes = summary.size_bytes
                do {
                    try Self.prepareExportOperationDirectory(rootPath: rootPath, opStagingDir: opStagingDir)
                } catch {
                    Self.shredAndRemoveItem(opStagingDir)
                    return .failure(NSError(
                        domain: "StrongHold",
                        code: 2,
                        userInfo: [NSLocalizedDescriptionKey: "Unable to prepare protected export staging directory."]
                    ))
                }
                let fileName = Self.neutralExportFileName(mimeType: summary.mime_type)
                let destURL = opStagingDir.appendingPathComponent(fileName, isDirectory: false)

                let created = FileManager.default.createFile(
                    atPath: destURL.path,
                    contents: Data(),
                    attributes: [.protectionKey: FileProtectionType.complete]
                )
                guard created else {
                    Self.shredAndRemoveItem(opStagingDir)
                    return .failure(NSError(
                        domain: "StrongHold",
                        code: 2,
                        userInfo: [NSLocalizedDescriptionKey: "Unable to create complete-protected export staging file."]
                    ))
                }
                do {
                    var rv = URLResourceValues()
                    rv.isExcludedFromBackup = true
                    var mutableDest = destURL
                    try mutableDest.setResourceValues(rv)
                } catch {
                    Self.shredAndRemoveItem(opStagingDir)
                    return .failure(NSError(
                        domain: "StrongHold",
                        code: 2,
                        userInfo: [NSLocalizedDescriptionKey: "Unable to exclude staged export file from backup."]
                    ))
                }

                guard let output = OutputStream(url: destURL, append: false) else {
                    Self.shredAndRemoveItem(opStagingDir)
                    return .failure(NSError(
                        domain: "StrongHold",
                        code: 2,
                        userInfo: [NSLocalizedDescriptionKey: "Unable to open destination file stream."]
                    ))
                }
                output.open()

                var exportedBytes: UInt64 = 0
                for chunkIdx in 0..<chunkCount {
                    if Task.isCancelled {
                        output.close()
                        Self.shredAndRemoveItem(opStagingDir)
                        return .failure(NSError(
                            domain: "StrongHold",
                            code: 3,
                            userInfo: [NSLocalizedDescriptionKey: "Streaming export cancelled."]
                        ))
                    }
                    guard var chunkData = StrongHoldFfiClient.readItemChunk(
                        itemId: id,
                        chunkIndex: UInt32(chunkIdx)
                    ) else {
                        output.close()
                        Self.shredAndRemoveItem(opStagingDir)
                        return .failure(NSError(
                            domain: "StrongHold",
                            code: 4,
                            userInfo: [NSLocalizedDescriptionKey: "AEAD chunk \(chunkIdx) decryption failed."]
                        ))
                    }
                    if Task.isCancelled {
                        SecureEnclaveCustody.zeroizeData(&chunkData)
                        output.close()
                        Self.shredAndRemoveItem(opStagingDir)
                        return .failure(NSError(
                            domain: "StrongHold",
                            code: 3,
                            userInfo: [NSLocalizedDescriptionKey: "Streaming export cancelled."]
                        ))
                    }

                    let writeOk: Bool = chunkData.withUnsafeBytes { rawBuf in
                        guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                            return chunkData.isEmpty
                        }
                        var offset = 0
                        while offset < chunkData.count {
                            let w = output.write(base.advanced(by: offset), maxLength: chunkData.count - offset)
                            if w <= 0 {
                                return false
                            }
                            offset += w
                        }
                        return true
                    }
                    let chunkLen = UInt64(chunkData.count)
                    SecureEnclaveCustody.zeroizeData(&chunkData)

                    if !writeOk {
                        output.close()
                        Self.shredAndRemoveItem(opStagingDir)
                        return .failure(NSError(
                            domain: "StrongHold",
                            code: 5,
                            userInfo: [NSLocalizedDescriptionKey: output.streamError?.localizedDescription ?? "Failed writing exported chunk."]
                        ))
                    }

                    exportedBytes += chunkLen
                    let pct: Double = totalBytes > 0
                        ? min(max(Double(exportedBytes) / Double(totalBytes), 0.0), 1.0)
                        : 1.0
                    let label = totalBytes > 0
                        ? "Decrypting & exporting \(Self.formatTransferBytes(exportedBytes)) / \(Self.formatTransferBytes(totalBytes))..."
                        : "Decrypting & exporting \(Self.formatTransferBytes(exportedBytes))..."

                    if let strongSelf = self {
                        await MainActor.run {
                            guard strongSelf.uiEpoch == startEpoch,
                                  strongSelf.activeStreamExportOpId == opId else { return }
                            strongSelf.transferProgress = pct
                            strongSelf.transferLabel = label
                        }
                    }
                }
                output.close()

                guard exportedBytes == totalBytes else {
                    Self.shredAndRemoveItem(opStagingDir)
                    return .failure(NSError(
                        domain: "StrongHold",
                        code: 6,
                        userInfo: [NSLocalizedDescriptionKey: "Exported byte count mismatch."]
                    ))
                }
                return .success((destURL, summary.title, exportedBytes))
            }.value

            guard self.uiEpoch == startEpoch else {
                Self.shredAndRemoveItem(opStagingDir)
                return
            }
            guard self.activeStreamExportOpId == opId, !Task.isCancelled else {
                Self.shredAndRemoveItem(opStagingDir)
                return
            }

            self.busy = false
            self.transferProgress = nil
            self.transferLabel = nil
            self.streamExportTask = nil
            self.activeStreamExportOpId = nil

            switch outcome {
            case .success(let (url, title, bytes)):
                self.activeDetail = nil
                self.pendingStreamExportOpDir = opStagingDir
                self.pendingStreamExportURL = url
                self.pendingStreamExportSummary = (title, bytes)
                onReadyForPicker()
                self.isShowingStreamFileExporter = true
            case .failure(let err):
                Self.shredAndRemoveItem(opStagingDir)
                if !Task.isCancelled {
                    self.errorMessage = err.localizedDescription
                }
            }
        }
    }

    public func finishStreamExportPicker(completed: Bool) {
        endSystemFilePickerGrace()
        let summaryInfo = pendingStreamExportSummary
        let finishedOpDir = pendingStreamExportOpDir
        let finishedURL = pendingStreamExportURL
        pendingStreamExportOpDir = nil
        pendingStreamExportSummary = nil
        pendingStreamExportURL = nil
        isShowingStreamFileExporter = false
        if let dir = finishedOpDir {
            Self.shredAndRemoveItem(dir)
        } else if let url = finishedURL {
            Self.shredAndRemoveFile(url)
        }

        if completed, let (_, bytes) = summaryInfo {
            transientMessage = "Exported copy (\(Self.formatTransferBytes(bytes)))."
        }
    }

    public func cleanupStreamExportStaging() {
        let rootPath = enclave.storageRootPath()
        Self.shredAndClearExportStaging(rootPath: rootPath)
    }

    public func deleteItem(id: String) {
        let startEpoch = self.uiEpoch
        busy = true
        let q = searchQuery
        let cat = selectedCategory
        Task {
            let (delRes, listRes) = await Task.detached(priority: .userInitiated) {
                let d = StrongHoldFfiClient.dispatch(["cmd": "delete_item", "id": id])
                var listReq: [String: Any] = ["cmd": "list_items", "query": q]
                if let c = cat { listReq["kind"] = c.rawValue }
                let l = StrongHoldFfiClient.dispatch(listReq)
                return (d, l)
            }.value

            guard startEpoch == self.uiEpoch else { return }
            self.busy = false
            if delRes.ok {
                self.activeDetail = nil
                self.items = listRes.items ?? []
                if let st = listRes.status ?? delRes.status { self.status = st }
                self.transientMessage = "Cryptographically shredded item blocks."
            } else {
                self.errorMessage = delRes.error ?? "Delete failed."
            }
        }
    }

    /// Copies a secret to `UIPasteboard.general` with `.localOnly = true` (blocking Universal Clipboard
    /// Handoff leaks) and hardware-enforced `.expirationDate` of 20 seconds + automatic active wipe.
    public func copySensitiveSecret(_ secret: String) {
        guard !secret.isEmpty else { return }
        let startEpoch = self.uiEpoch
        let expiry = Date().addingTimeInterval(20.0)
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: secret]],
            options: [
                .localOnly: true,
                .expirationDate: expiry
            ]
        )
        hasActiveCopiedSecret = true

        clipboardTask?.cancel()
        clipboardTask = Task {
            for remaining in stride(from: 20, through: 1, by: -1) {
                if Task.isCancelled || startEpoch != self.uiEpoch { return }
                self.clipboardCountdownSec = remaining
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
            if !Task.isCancelled && startEpoch == self.uiEpoch {
                self.scrubClipboardImmediate()
                self.transientMessage = "Clipboard automatically scrubbed."
            }
        }
    }

    public func copyPublicText(_ text: String, label: String) {
        guard !text.isEmpty else { return }
        UIPasteboard.general.string = text
        hasActiveCopiedSecret = true
        transientMessage = "Copied \(label) to clipboard."
    }

    public func prepareShvaultExport(
        singleItemId: String?,
        recipientPqPubkeyB64: String?,
        exportPassphrase: String?
    ) {
        if let sid = singleItemId, !sid.isEmpty,
           let target = items.first(where: { $0.id == sid }),
           target.size_bytes > Self.maxPhotoExifBytes {
            endSystemFilePickerGrace()
            errorMessage = "Items over 64 MiB cannot be bundled into an in-RAM .shvault archive — tap \"Stream-Export File\" instead."
            return
        } else if (singleItemId == nil || singleItemId?.isEmpty == true),
                  items.contains(where: { $0.size_bytes > Self.maxPhotoExifBytes }) {
            endSystemFilePickerGrace()
            errorMessage = "Vault contains > 64 MiB files; export large files via \"Stream-Export File\" and smaller items individually via .shvault."
            return
        }
        let startEpoch = self.uiEpoch
        busy = true
        errorMessage = nil
        Task {
            let res = await Task.detached(priority: .userInitiated) {
                var req: [String: Any] = ["cmd": "export_shvault"]
                if let sid = singleItemId, !sid.isEmpty { req["single_item_id"] = sid }
                if let rpk = recipientPqPubkeyB64, !rpk.isEmpty { req["recipient_pq_pubkey_b64"] = rpk }
                if let pw = exportPassphrase, !pw.isEmpty { req["export_passphrase"] = pw }
                return StrongHoldFfiClient.dispatch(req)
            }.value

            guard startEpoch == self.uiEpoch else {
                self.endSystemFilePickerGrace()
                return
            }
            self.busy = false
            if res.ok, let b64 = res.archive_b64, let archiveData = Data(base64Encoded: b64) {
                self.exportDocument = ShVaultArchiveDocument(archiveData: archiveData)
                self.beginSystemFilePickerGrace()
                self.isShowingFileExporter = true
            } else {
                self.endSystemFilePickerGrace()
                self.errorMessage = res.error ?? "PQ .shvault export failed."
            }
        }
    }

    public func importShvaultURL(_ url: URL, exportPassphrase: String?) {
        let startEpoch = self.uiEpoch
        guard var archiveData = Self.readSecurityScopedURLIntoRam(url) else {
            errorMessage = "Unable to read .shvault archive."
            return
        }
        let b64 = archiveData.base64EncodedString()
        SecureEnclaveCustody.zeroizeData(&archiveData)

        busy = true
        errorMessage = nil
        let q = searchQuery
        let cat = selectedCategory

        Task {
            let (impRes, listRes) = await Task.detached(priority: .userInitiated) {
                var req: [String: Any] = [
                    "cmd": "import_shvault",
                    "archive_b64": b64
                ]
                if let pw = exportPassphrase, !pw.isEmpty {
                    req["export_passphrase"] = pw
                }
                let imp = StrongHoldFfiClient.dispatch(req)
                var listReq: [String: Any] = ["cmd": "list_items", "query": q]
                if let c = cat { listReq["kind"] = c.rawValue }
                let l = StrongHoldFfiClient.dispatch(listReq)
                return (imp, l)
            }.value

            guard startEpoch == self.uiEpoch else { return }
            self.busy = false
            if impRes.ok {
                let count = impRes.imported_count ?? 0
                self.items = listRes.items ?? []
                if let st = listRes.status ?? impRes.status { self.status = st }
                self.transientMessage = "Verified ML-DSA-65 + Ed25519 signature & imported \(count) item(s)."
            } else {
                self.errorMessage = impRes.error ?? "Invalid .shvault signature or decryption key."
            }
        }
    }

    /// Immediately clears `UIPasteboard.general` on `willResignActive`, `didEnterBackground`,
    /// `zeroize`, or 20-second auto-expiry.
    public func scrubClipboardImmediate() {
        clipboardTask?.cancel()
        clipboardTask = nil
        if hasActiveCopiedSecret || clipboardCountdownSec > 0 {
            UIPasteboard.general.items = []
        } else {
            UIPasteboard.general.items = []
        }
        hasActiveCopiedSecret = false
        clipboardCountdownSec = 0
    }

    private func streamSecurityScopedURL(
        url: URL,
        kind: IosVaultItemKind,
        title: String,
        subtitle: String,
        tags: [String],
        mimeType: String,
        lockedQuickDrop: Bool,
        startEpoch: UInt64
    ) async -> FfiResponse {
        let bufferCap = Self.streamBufferSize
        let maxPhotoBytes = Self.maxPhotoExifBytes
        let maxFileBytes = Self.maxStreamFileBytes
        let photoCapMsg = "Photos with automatic RAM EXIF stripping are capped at 64 MiB — import larger raw media via File (up to 2 GiB)."

        return await Task.detached(priority: .userInitiated) { [weak self] in
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed { url.stopAccessingSecurityScopedResource() }
            }

            let preReadBytes: UInt64? = Self.queryUncachedFileSize(url)
            let preModDate: Date? = Self.queryUncachedModificationDate(url)
            let declaredBytes: UInt64 = preReadBytes ?? 0

            if kind == .photo && declaredBytes > maxPhotoBytes {
                return FfiResponse.failure(photoCapMsg)
            }
            if declaredBytes > maxFileBytes {
                return FfiResponse.failure("Selected file exceeds the 2 GiB (2,048 MiB) item limit.")
            }

            let beginCmd = lockedQuickDrop ? "quick_drop_stream_begin" : "stream_put_begin"
            let beginRes = StrongHoldFfiClient.dispatch([
                "cmd": beginCmd,
                "kind": kind.rawValue,
                "title": title,
                "subtitle": subtitle,
                "tags": tags,
                "mime_type": mimeType
            ])
            guard beginRes.ok, let streamId = beginRes.stream_id, !streamId.isEmpty else {
                return FfiResponse.failure(beginRes.error ?? "Failed to start upload stream.")
            }

            guard let input = InputStream(url: url) else {
                _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                return FfiResponse.failure("Unable to open input stream for selected file.")
            }
            input.open()
            defer { input.close() }

            var buffer = [UInt8](repeating: 0, count: bufferCap)
            defer {
                for idx in buffer.indices {
                    buffer[idx] = 0
                }
            }

            var streamedBytes: UInt64 = 0
            while true {
                if Task.isCancelled {
                    _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                    return FfiResponse.failure("Stream cancelled.")
                }
                let readCount = buffer.withUnsafeMutableBufferPointer { ptr -> Int in
                    guard let base = ptr.baseAddress else { return -1 }
                    return input.read(base, maxLength: bufferCap)
                }
                if readCount < 0 {
                    _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                    return FfiResponse.failure(input.streamError?.localizedDescription ?? "File stream read error.")
                }
                if readCount == 0 {
                    break
                }

                streamedBytes += UInt64(readCount)
                if kind == .photo && streamedBytes > maxPhotoBytes {
                    _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                    return FfiResponse.failure(photoCapMsg)
                }
                if streamedBytes > maxFileBytes {
                    _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                    return FfiResponse.failure("Selected file exceeds the 2 GiB (2,048 MiB) item limit.")
                }

                let chunkRes = buffer.withUnsafeBufferPointer { ptr -> FfiResponse in
                    guard let base = ptr.baseAddress else { return FfiResponse.failure("null_buffer") }
                    return StrongHoldFfiClient.streamWriteChunk(
                        streamId: streamId,
                        bytes: base,
                        length: readCount
                    )
                }
                if !chunkRes.ok {
                    _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                    return chunkRes
                }

                let progress: Double? = declaredBytes > 0
                    ? min(max(Double(streamedBytes) / Double(declaredBytes), 0.0), 1.0)
                    : nil
                let label: String = declaredBytes > 0
                    ? "Encrypting \(Self.formatTransferBytes(streamedBytes)) / \(Self.formatTransferBytes(declaredBytes))..."
                    : "Encrypting \(Self.formatTransferBytes(streamedBytes))..."

                if let strongSelf = self {
                    await MainActor.run {
                        guard startEpoch == strongSelf.uiEpoch else { return }
                        strongSelf.transferProgress = progress
                        strongSelf.transferLabel = label
                    }
                }
            }

            let postReadBytes: UInt64? = Self.queryUncachedFileSize(url)
            let postModDate: Date? = Self.queryUncachedModificationDate(url)
            if let pre = preReadBytes, streamedBytes != pre {
                _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                return FfiResponse.failure("Source file size changed or truncated during import.")
            }
            if let post = postReadBytes, streamedBytes != post {
                _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                return FfiResponse.failure("Source file size changed or truncated during import.")
            }
            if let pre = preReadBytes, let post = postReadBytes, pre != post {
                _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                return FfiResponse.failure("Source file size changed during import.")
            }
            if let preMod = preModDate, let postMod = postModDate, preMod != postMod {
                _ = StrongHoldFfiClient.dispatch(["cmd": "stream_abort", "stream_id": streamId])
                return FfiResponse.failure("Source file was modified during import.")
            }

            return StrongHoldFfiClient.dispatch([
                "cmd": "stream_finish",
                "stream_id": streamId
            ])
        }.value
    }

    nonisolated private static func queryUncachedFileSize(_ url: URL) -> UInt64? {
        var freshURL = url
        freshURL.removeAllCachedResourceValues()
        if let sz = (try? freshURL.resourceValues(forKeys: [.fileSizeKey]).fileSize), sz >= 0 {
            return UInt64(sz)
        }
        if let num = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size]) as? NSNumber,
           num.int64Value >= 0 {
            return num.uint64Value
        }
        return nil
    }

    nonisolated private static func queryUncachedModificationDate(_ url: URL) -> Date? {
        var freshURL = url
        freshURL.removeAllCachedResourceValues()
        if let dt = try? freshURL.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate {
            return dt
        }
        return (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
    }

    nonisolated private static func extensionFromMimeType(_ mimeType: String?) -> String? {
        guard let raw = mimeType else { return nil }
        let clean = raw
            .split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)
            .first
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() } ?? ""
        switch clean {
        case "application/pdf": return "pdf"
        case "text/markdown", "text/x-markdown": return "md"
        case "text/plain": return "txt"
        case "text/csv": return "csv"
        case "application/json": return "json"
        case "image/jpeg", "image/jpg": return "jpg"
        case "image/png": return "png"
        case "image/webp": return "webp"
        case "image/gif": return "gif"
        case "image/heic": return "heic"
        case "video/mp4": return "mp4"
        case "video/quicktime": return "mov"
        case "video/x-matroska": return "mkv"
        case "video/webm": return "webm"
        case "audio/mpeg": return "mp3"
        case "audio/mp4", "audio/x-m4a": return "m4a"
        case "audio/wav", "audio/x-wav": return "wav"
        case "audio/ogg": return "ogg"
        case "application/zip": return "zip"
        case "application/gzip": return "gz"
        case "application/x-tar": return "tar"
        default: return nil
        }
    }

    nonisolated public static func neutralExportFileName(mimeType: String?) -> String {
        let ext = extensionFromMimeType(mimeType) ?? "bin"
        return "stronghold-export.\(ext)"
    }

    nonisolated private static func exportOperationStagingDirectory(
        rootPath: String,
        operationId: String
    ) -> URL {
        URL(fileURLWithPath: rootPath, isDirectory: true)
            .appendingPathComponent("export-staging", isDirectory: true)
            .appendingPathComponent(operationId, isDirectory: true)
    }

    nonisolated private static func prepareExportOperationDirectory(
        rootPath: String,
        opStagingDir: URL
    ) throws {
        let baseStagingDir = URL(fileURLWithPath: rootPath, isDirectory: true)
            .appendingPathComponent("export-staging", isDirectory: true)
        try FileManager.default.createDirectory(
            at: baseStagingDir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: baseStagingDir.path
        )
        var baseRv = URLResourceValues()
        baseRv.isExcludedFromBackup = true
        var mutableBaseDir = baseStagingDir
        try mutableBaseDir.setResourceValues(baseRv)

        try FileManager.default.createDirectory(
            at: opStagingDir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: opStagingDir.path
        )
        var opRv = URLResourceValues()
        opRv.isExcludedFromBackup = true
        var mutableOpDir = opStagingDir
        try mutableOpDir.setResourceValues(opRv)
    }

    nonisolated private static func shredAndRemoveFile(_ url: URL) {
        let fd = open(url.path, O_RDWR)
        if fd >= 0 {
            var st = stat()
            if fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size <= 65_536 {
                let count = Int(st.st_size)
                var chaff = (try? SecureEnclaveCustody.randomBytes(count: count)) ?? Data(count: count)
                _ = chaff.withUnsafeBytes { rawBuf in
                    if let base = rawBuf.baseAddress {
                        _ = write(fd, base, count)
                    }
                }
                SecureEnclaveCustody.zeroizeData(&chaff)
                _ = fsync(fd)
            } else {
                _ = ftruncate(fd, 0)
            }
            close(fd)
        }
        try? FileManager.default.removeItem(at: url)
    }

    nonisolated private static func shredAndRemoveItem(_ url: URL) {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            return
        }
        if isDir.boolValue {
            if let children = try? FileManager.default.contentsOfDirectory(
                at: url,
                includingPropertiesForKeys: nil
            ) {
                for child in children {
                    shredAndRemoveItem(child)
                }
            }
            try? FileManager.default.removeItem(at: url)
        } else {
            shredAndRemoveFile(url)
        }
    }

    nonisolated private static func shredAndClearExportStaging(rootPath: String) {
        let stagingDir = URL(fileURLWithPath: rootPath, isDirectory: true)
            .appendingPathComponent("export-staging", isDirectory: true)
        shredAndRemoveItem(stagingDir)
    }

    nonisolated private static func mimeForURL(_ url: URL) -> String {
        let ext = url.pathExtension.lowercased()
        switch ext {
        case "pdf": return "application/pdf"
        case "txt", "md": return "text/plain"
        case "jpg", "jpeg": return "image/jpeg"
        case "png": return "image/png"
        case "mp4": return "video/mp4"
        case "mov": return "video/quicktime"
        default: return "application/octet-stream"
        }
    }

    nonisolated public static func formatSummaryBytes(_ b: UInt64) -> String {
        let posix = Locale(identifier: "en_US_POSIX")
        if b < 1024 { return "\(b) B" }
        if b < 1024 * 1024 {
            return String(format: "%.1f KiB", locale: posix, Double(b) / 1024.0)
        }
        let binary: String
        if b < 1024 * 1024 * 1024 {
            binary = String(format: "%.2f MiB", locale: posix, Double(b) / (1024.0 * 1024.0))
        } else {
            binary = String(format: "%.2f GiB", locale: posix, Double(b) / (1024.0 * 1024.0 * 1024.0))
        }
        let decimal: String
        if b >= 1_000_000_000 {
            decimal = String(format: "%.2f GB", locale: posix, Double(b) / 1_000_000_000.0)
        } else {
            decimal = String(format: "%.2f MB", locale: posix, Double(b) / 1_000_000.0)
        }
        return "\(binary) (\(decimal))"
    }

    nonisolated public static func formatDetailBytes(_ b: UInt64) -> String {
        if b < 1024 { return "\(b) B" }
        return "\(formatSummaryBytes(b)) \u{00B7} \(formatGroupedBytes(b)) B"
    }

    nonisolated public static func formatGroupedBytes(_ b: UInt64) -> String {
        let digits = Array(String(b))
        guard digits.count > 3 else { return String(digits) }
        var out: [Character] = []
        out.reserveCapacity(digits.count + (digits.count - 1) / 3)
        for (idx, ch) in digits.enumerated() {
            if idx > 0 && (digits.count - idx) % 3 == 0 {
                out.append(",")
            }
            out.append(ch)
        }
        return String(out)
    }

    nonisolated private static func formatTransferBytes(_ b: UInt64) -> String {
        formatSummaryBytes(b)
    }

    nonisolated private static func formatLargeHeaderPreview(_ prefixData: Data, totalBytes: UInt64) -> String {
        if totalBytes == 0 || prefixData.isEmpty { return "(Empty 0-byte payload)" }
        let sample = prefixData.prefix(4096)
        if !sample.contains(0), let utf8 = String(data: prefixData, encoding: .utf8) {
            if totalBytes > UInt64(prefixData.count) {
                return "\(utf8)\n\n--- [Header preview truncated in RAM at \(prefixData.count) B of \(totalBytes) bytes] ---"
            }
            return utf8
        }
        var out = "Large Encrypted Binary File (Constant-RAM Stream Inspector)\n"
        out += "Total Size: \(totalBytes) bytes\n\n"
        out += "First \(min(prefixData.count, 256)) bytes (Hex):\n"
        let slice = Array(prefixData.prefix(256))
        for offset in stride(from: 0, to: slice.count, by: 16) {
            let end = min(offset + 16, slice.count)
            let hexLine = slice[offset..<end].map { String(format: "%02x", $0) }.joined(separator: " ")
            out += String(format: "%04x: %@\n", offset, hexLine)
        }
        return out
    }

    nonisolated private static func readSecurityScopedURLIntoRam(_ url: URL) -> Data? {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        let maxArchiveBytes: UInt64 = 64 * 1024 * 1024
        let preSize = queryUncachedFileSize(url)
        if let fileSize = preSize, fileSize > maxArchiveBytes {
            return nil
        }
        guard let data = try? Data(contentsOf: url), UInt64(data.count) <= maxArchiveBytes else {
            return nil
        }
        let postSize = queryUncachedFileSize(url)
        if let pre = preSize, UInt64(data.count) != pre {
            return nil
        }
        if let post = postSize, UInt64(data.count) != post {
            return nil
        }
        if let pre = preSize, let post = postSize, pre != post {
            return nil
        }
        return data
    }

    nonisolated private static func parseTags(_ csv: String) -> [String] {
        csv.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    nonisolated private static func formatTextOrHex(_ data: Data) -> String {
        if data.isEmpty { return "(Empty 0-byte payload)" }
        let sample = data.prefix(4096)
        if !sample.contains(0), let utf8 = String(data: data.prefix(32_768), encoding: .utf8) {
            if data.count > 32_768 {
                return "\(utf8)\n\n--- [Preview truncated in RAM at 32 KiB of \(data.count) bytes] ---"
            }
            return utf8
        }
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        var out = "Binary Document / Archive (In-RAM Inspector)\n"
        out += "Size: \(data.count) bytes\n"
        out += "SHA-256: \(digest)\n\nFirst \(min(data.count, 256)) bytes (Hex):\n"
        let slice = Array(data.prefix(256))
        for offset in stride(from: 0, to: slice.count, by: 16) {
            let end = min(offset + 16, slice.count)
            let hexLine = slice[offset..<end].map { String(format: "%02x", $0) }.joined(separator: " ")
            out += String(format: "%04x: %@\n", offset, hexLine)
        }
        return out
    }
}

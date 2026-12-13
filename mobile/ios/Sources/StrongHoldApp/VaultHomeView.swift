import PDFKit
import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// UIKit `UIDocumentPickerViewController` export sheet for constant-RAM (`<= 4 MiB`) streamed
/// decrypted file exports up to `2 GiB`, shredding the backup-excluded staging file immediately
/// on picker completion or cancellation.
struct IosStreamedExportPickerSheet: UIViewControllerRepresentable {
    let exportURL: URL
    let onCompleted: (Bool) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onCompleted: onCompleted)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forExporting: [exportURL], asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onCompleted: (Bool) -> Void
        private var finished = false

        init(onCompleted: @escaping (Bool) -> Void) {
            self.onCompleted = onCompleted
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard !finished else { return }
            finished = true
            onCompleted(true)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            guard !finished else { return }
            finished = true
            onCompleted(false)
        }
    }
}

/// Zero-temp-file `PDFView` bridge rendering an in-RAM `PDFKit.PDFDocument(data:)`.
struct InRamPdfKitView: UIViewRepresentable {
    let document: PDFDocument

    func makeUIView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.displayMode = .singlePageContinuous
        view.displayDirection = .vertical
        view.document = document
        return view
    }

    func updateUIView(_ uiView: PDFView, context: Context) {
        if uiView.document !== document {
            uiView.document = document
        }
    }
}

struct VaultHomeView: View {
    @ObservedObject var viewModel: StrongHoldViewModel
    @ObservedObject var privacyShield: SplashBoardPrivacyShield

    @State private var showNewNoteSheet = false
    @State private var showNewSecretSheet = false
    @State private var showPqDeadDropSheet = false
    @State private var singleExportItemId: String? = nil

    @State private var selectedPhotoItem: PhotosPickerItem? = nil
    @State private var showDocumentImporter = false
    @State private var showShvaultImporter = false
    @State private var pendingShvaultImportPassphrase: String? = nil

    var body: some View {
        NavigationStack {
            VStack(spacing: 10) {
                if viewModel.clipboardCountdownSec > 0 {
                    Text("Local-only clipboard active — auto-expiring in \(viewModel.clipboardCountdownSec)s")
                        .font(.caption.weight(.semibold))
                        .padding(8)
                        .frame(maxWidth: .infinity)
                        .background(Color.blue.opacity(0.22))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .padding(.horizontal)
                }

                if let transferLabel = viewModel.transferLabel {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(transferLabel)
                            .font(.caption.weight(.semibold))
                        if let pct = viewModel.transferProgress {
                            ProgressView(value: pct)
                        } else {
                            ProgressView()
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(red: 0.10, green: 0.16, blue: 0.24))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .padding(.horizontal)
                }

                if let banner = viewModel.errorMessage ?? viewModel.transientMessage {
                    let isError = viewModel.errorMessage != nil
                    Text(banner)
                        .font(.caption)
                        .foregroundStyle(isError ? .red : Color(red: 0.18, green: 0.90, blue: 0.62))
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(isError ? Color.red.opacity(0.16) : Color(red: 0.10, green: 0.22, blue: 0.17))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .padding(.horizontal)
                        .onTapGesture { viewModel.dismissBanner() }
                }

                // In-RAM Search Bar
                HStack {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField("Search encrypted in-RAM index...", text: $viewModel.searchQuery)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .onChange(of: viewModel.searchQuery) { _, _ in
                            viewModel.refreshItems()
                        }
                }
                .padding(10)
                .background(Color(red: 0.09, green: 0.12, blue: 0.16))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .padding(.horizontal)

                // Category Chips: All, Notes, Secrets, Photos, Files
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        categoryChip(label: "All", kind: nil)
                        ForEach(IosVaultItemKind.allCases) { kind in
                            categoryChip(label: kind.displayLabel, kind: kind)
                        }
                    }
                    .padding(.horizontal)
                }

                // Add Item Action Row
                HStack(spacing: 8) {
                    Button {
                        showNewNoteSheet = true
                    } label: {
                        Label("Note", systemImage: "note.text.badge.plus")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)

                    Button {
                        showNewSecretSheet = true
                    } label: {
                        Label("Secret", systemImage: "key.fill")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)

                    PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                        Label("Photo", systemImage: "photo.fill")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)

                    Button {
                        privacyShield.beginSystemFilePickerGrace()
                        showDocumentImporter = true
                    } label: {
                        Label("File", systemImage: "doc.fill.badge.plus")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.busy)
                }
                .padding(.horizontal)

                if viewModel.items.isEmpty {
                    Spacer()
                    Text("No matching items in encrypted RAM index.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                } else {
                    List(viewModel.items) { item in
                        Button {
                            viewModel.openItemDetail(id: item.id)
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: item.kind.systemIcon)
                                    .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.title)
                                        .font(.headline)
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    Text("\(item.subtitle.isEmpty ? item.mime_type : item.subtitle) • \(Self.formatBytes(item.size_bytes))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                    if !item.tags.isEmpty {
                                        Text(item.tags.map { "#\($0)" }.joined(separator: "  "))
                                            .font(.caption2)
                                            .foregroundStyle(.cyan)
                                            .lineLimit(1)
                                    }
                                }
                            }
                        }
                    }
                    .listStyle(.plain)
                }
            }
            .navigationTitle("StrongHold Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        singleExportItemId = nil
                        showPqDeadDropSheet = true
                    } label: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        privacyShield.forceImmediateLockAndZeroize()
                    } label: {
                        Label("Lock", systemImage: "lock.fill")
                            .font(.subheadline.bold())
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(red: 0.18, green: 0.90, blue: 0.62))
                    .foregroundStyle(.black)
                }
            }
        }
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let item = newItem else { return }
            Task {
                if let rawData = try? await item.loadTransferable(type: Data.self) {
                    viewModel.importPhotoData(rawData)
                }
                selectedPhotoItem = nil
            }
        }
        .fileImporter(
            isPresented: $showDocumentImporter,
            allowedContentTypes: [.item]
        ) { result in
            privacyShield.endSystemFilePickerGrace()
            switch result {
            case .success(let url):
                viewModel.importDocumentURL(url)
            case .failure:
                viewModel.handleDocumentPickerCancelled()
            }
        }
        .onChange(of: showDocumentImporter) { _, presented in
            if !presented {
                viewModel.handleDocumentPickerCancelled()
                privacyShield.endSystemFilePickerGrace()
            }
        }
        .fileImporter(
            isPresented: $showShvaultImporter,
            allowedContentTypes: [.item, .data]
        ) { result in
            privacyShield.endSystemFilePickerGrace()
            let pw = pendingShvaultImportPassphrase
            pendingShvaultImportPassphrase = nil
            switch result {
            case .success(let url):
                viewModel.importShvaultURL(url, exportPassphrase: pw)
            case .failure:
                viewModel.handleDocumentPickerCancelled()
            }
        }
        .onChange(of: showShvaultImporter) { _, presented in
            if !presented {
                privacyShield.endSystemFilePickerGrace()
                DispatchQueue.main.async {
                    if !showShvaultImporter {
                        pendingShvaultImportPassphrase = nil
                    }
                }
            }
        }
        .fileExporter(
            isPresented: $viewModel.isShowingFileExporter,
            document: viewModel.exportDocument,
            contentType: .data,
            defaultFilename: "stronghold-dead-drop.shvault"
        ) { result in
            privacyShield.endSystemFilePickerGrace()
            viewModel.exportDocument = nil
            switch result {
            case .success:
                viewModel.transientMessage = "Exported signed ML-KEM-768 + ML-DSA-65 .shvault archive."
            case .failure:
                viewModel.handleDocumentPickerCancelled()
            }
        }
        .onChange(of: viewModel.isShowingFileExporter) { _, presented in
            if !presented {
                viewModel.handleDocumentPickerCancelled()
                privacyShield.endSystemFilePickerGrace()
            }
        }
        .sheet(isPresented: $showNewNoteSheet) {
            IosNoteEditorSheet(
                existingSummary: nil,
                initialBody: "",
                onSave: { title, sub, tags, body in
                    showNewNoteSheet = false
                    viewModel.saveNote(id: nil, title: title, subtitle: sub, tagsCsv: tags, body: body)
                }
            )
        }
        .sheet(isPresented: $showNewSecretSheet) {
            IosCredentialEditorSheet(
                existingSummary: nil,
                initialPayload: IosCredentialPayload(),
                onSave: { title, tags, cred in
                    showNewSecretSheet = false
                    viewModel.saveCredential(id: nil, title: title, tagsCsv: tags, credential: cred)
                }
            )
        }
        .sheet(item: $viewModel.activeDetail) { detail in
            IosItemDetailViewerSheet(
                detail: detail,
                viewModel: viewModel,
                onExportSingle: { itemId in
                    viewModel.activeDetail = nil
                    singleExportItemId = itemId
                    showPqDeadDropSheet = true
                },
                onStreamExportFile: { itemId in
                    viewModel.streamExportItemToDocumentPicker(id: itemId) {
                        privacyShield.beginSystemFilePickerGrace()
                    }
                }
            )
        }
        .sheet(
            isPresented: $viewModel.isShowingStreamFileExporter,
            onDismiss: {
                privacyShield.endSystemFilePickerGrace()
                viewModel.finishStreamExportPicker(completed: false)
            }
        ) {
            if let exportURL = viewModel.pendingStreamExportURL {
                IosStreamedExportPickerSheet(exportURL: exportURL) { completed in
                    privacyShield.endSystemFilePickerGrace()
                    viewModel.finishStreamExportPicker(completed: completed)
                }
            }
        }
        .sheet(isPresented: $showPqDeadDropSheet) {
            IosPqDeadDropSheet(
                fingerprintHex: viewModel.status.pq_kem_fingerprint_hex,
                ownPublicKeyB64: viewModel.status.pq_kem_public_key_b64,
                singleItemId: singleExportItemId,
                onCopyPublic: { label, val in
                    viewModel.copyPublicText(val, label: label)
                },
                onExport: { recipientPk, exportPass in
                    let targetId = singleExportItemId
                    showPqDeadDropSheet = false
                    viewModel.prepareShvaultExport(
                        singleItemId: targetId,
                        recipientPqPubkeyB64: recipientPk,
                        exportPassphrase: exportPass
                    )
                },
                onImport: { exportPass in
                    pendingShvaultImportPassphrase = exportPass
                    showPqDeadDropSheet = false
                    privacyShield.beginSystemFilePickerGrace()
                    showShvaultImporter = true
                }
            )
        }
    }

    @ViewBuilder
    private func categoryChip(label: String, kind: IosVaultItemKind?) -> some View {
        let selected = viewModel.selectedCategory == kind
        Button {
            viewModel.selectedCategory = kind
            viewModel.refreshItems()
        } label: {
            Text(label)
                .font(.caption.weight(selected ? .bold : .regular))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(selected ? Color(red: 0.18, green: 0.90, blue: 0.62) : Color(red: 0.11, green: 0.15, blue: 0.20))
                .foregroundStyle(selected ? .black : .white)
                .clipShape(Capsule())
        }
    }

    static func formatBytes(_ b: UInt64) -> String {
        StrongHoldViewModel.formatSummaryBytes(b)
    }

    static func formatDetailBytes(_ b: UInt64) -> String {
        StrongHoldViewModel.formatDetailBytes(b)
    }
}

private struct IosNoteEditorSheet: View {
    let existingSummary: FfiItemSummary?
    @State var title: String
    @State var subtitle: String
    @State var tagsCsv: String
    @State var markdownBody: String
    let onSave: (String, String, String, String) -> Void
    @Environment(\.dismiss) private var dismiss

    init(
        existingSummary: FfiItemSummary?,
        initialBody: String,
        onSave: @escaping (String, String, String, String) -> Void
    ) {
        self.existingSummary = existingSummary
        _title = State(initialValue: existingSummary?.title ?? "")
        _subtitle = State(initialValue: existingSummary?.subtitle ?? "")
        _tagsCsv = State(initialValue: existingSummary?.tags.joined(separator: ", ") ?? "")
        _markdownBody = State(initialValue: initialBody)
        self.onSave = onSave
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Metadata") {
                    TextField("Title", text: $title)
                        .autocorrectionDisabled(true)
                    TextField("Subtitle / Context", text: $subtitle)
                        .autocorrectionDisabled(true)
                    TextField("Tags (comma-separated)", text: $tagsCsv)
                        .autocorrectionDisabled(true)
                }
                Section("Encrypted Markdown / Plaintext (In-RAM)") {
                    TextEditor(text: $markdownBody)
                        .frame(minHeight: 220)
                        .font(.system(.body, design: .monospaced))
                        .autocorrectionDisabled(true)
                }
            }
            .navigationTitle(existingSummary == nil ? "New Note" : "Edit Note")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        onSave(title, subtitle, tagsCsv, markdownBody)
                    }
                    .fontWeight(.bold)
                }
            }
        }
    }
}

private struct IosCredentialEditorSheet: View {
    let existingSummary: FfiItemSummary?
    @State var title: String
    @State var username: String
    @State var secret: String
    @State var url: String
    @State var notes: String
    @State var tagsCsv: String
    let onSave: (String, String, IosCredentialPayload) -> Void
    @Environment(\.dismiss) private var dismiss

    init(
        existingSummary: FfiItemSummary?,
        initialPayload: IosCredentialPayload,
        onSave: @escaping (String, String, IosCredentialPayload) -> Void
    ) {
        self.existingSummary = existingSummary
        _title = State(initialValue: existingSummary?.title ?? "")
        _username = State(initialValue: initialPayload.username)
        _secret = State(initialValue: initialPayload.secret)
        _url = State(initialValue: initialPayload.url)
        _notes = State(initialValue: initialPayload.notes)
        _tagsCsv = State(initialValue: existingSummary?.tags.joined(separator: ", ") ?? "")
        self.onSave = onSave
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Credential / Secret") {
                    TextField("Label / Service", text: $title).autocorrectionDisabled(true)
                    TextField("Username / Handle", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    SecureField("Password / Seed Phrase / Key", text: $secret)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    TextField("Reference / Endpoint", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    TextField("Notes", text: $notes).autocorrectionDisabled(true)
                    TextField("Tags (comma-separated)", text: $tagsCsv).autocorrectionDisabled(true)
                }
            }
            .navigationTitle(existingSummary == nil ? "New Secret" : "Edit Secret")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        onSave(
                            title,
                            tagsCsv,
                            IosCredentialPayload(username: username, secret: secret, url: url, notes: notes)
                        )
                    }
                    .fontWeight(.bold)
                }
            }
        }
    }
}

private struct IosItemDetailViewerSheet: View {
    let detail: ActiveIosItemDetail
    @ObservedObject var viewModel: StrongHoldViewModel
    let onExportSingle: (String) -> Void
    let onStreamExportFile: (String) -> Void

    @State private var revealSecret = false
    @State private var isEditing = false

    var body: some View {
        NavigationStack {
            Group {
                switch detail {
                case .note(let summary, let bodyText):
                    if isEditing {
                        IosNoteEditorSheet(
                            existingSummary: summary,
                            initialBody: bodyText,
                            onSave: { t, sub, tags, b in
                                isEditing = false
                                viewModel.saveNote(id: summary.id, title: t, subtitle: sub, tagsCsv: tags, body: b)
                            }
                        )
                    } else {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 14) {
                                if !summary.subtitle.isEmpty {
                                    Text(summary.subtitle).font(.caption).foregroundStyle(.secondary)
                                }
                                Text(bodyText.isEmpty ? "(Empty note)" : bodyText)
                                    .font(.system(.body, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(12)
                                    .background(Color(red: 0.09, green: 0.12, blue: 0.16))
                                    .clipShape(RoundedRectangle(cornerRadius: 10))

                                actionButtons(summary: summary, editable: true)
                            }
                            .padding()
                        }
                    }

                case .credential(let summary, let cred):
                    if isEditing {
                        IosCredentialEditorSheet(
                            existingSummary: summary,
                            initialPayload: cred,
                            onSave: { t, tags, updated in
                                isEditing = false
                                viewModel.saveCredential(id: summary.id, title: t, tagsCsv: tags, credential: updated)
                            }
                        )
                    } else {
                        List {
                            if !cred.username.isEmpty {
                                Section("Username") {
                                    HStack {
                                        Text(cred.username).font(.system(.body, design: .monospaced))
                                        Spacer()
                                        Button("Copy") { viewModel.copySensitiveSecret(cred.username) }
                                    }
                                }
                            }
                            Section("Secret (20s Local-Only Expiring Pasteboard)") {
                                Text(revealSecret ? cred.secret : "••••••••••••••••")
                                    .font(.system(.body, design: .monospaced))
                                HStack {
                                    Button(revealSecret ? "Hide" : "Reveal") {
                                        revealSecret.toggle()
                                    }
                                    Spacer()
                                    Button("Copy (20s Clear)") {
                                        viewModel.copySensitiveSecret(cred.secret)
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            }
                            if !cred.url.isEmpty || !cred.notes.isEmpty {
                                Section("Details") {
                                    if !cred.url.isEmpty { Text(cred.url).font(.caption) }
                                    if !cred.notes.isEmpty { Text(cred.notes) }
                                }
                            }
                            Section {
                                actionButtons(summary: summary, editable: true)
                            }
                        }
                    }

                case .photo(let summary, let uiImg, let byteCount):
                    ScrollView {
                        VStack(spacing: 14) {
                            Text("100% EXIF/GPS/XMP Stripped in Rust RAM • \(VaultHomeView.formatDetailBytes(UInt64(max(byteCount, 0)))) • 0 Temp Files")
                                .font(.caption2)
                                .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))

                            if let image = uiImg {
                                Image(uiImage: image)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(maxHeight: 460)
                                    .clipShape(RoundedRectangle(cornerRadius: 10))
                            } else {
                                Text("Decrypted \(byteCount) bytes in RAM (preview unavailable).")
                                    .foregroundStyle(.secondary)
                            }
                            actionButtons(summary: summary, editable: false)
                        }
                        .padding()
                    }

                case .document(let summary, let pdfDoc, let textSummary):
                    VStack(spacing: 12) {
                        Text("\(summary.mime_type) • \(VaultHomeView.formatDetailBytes(summary.size_bytes)) • In-RAM Viewer (0 Temp Files)")
                            .font(.caption2)
                            .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))

                        if let pdf = pdfDoc {
                            InRamPdfKitView(document: pdf)
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else {
                            ScrollView {
                                Text(textSummary)
                                    .font(.system(.caption, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding()
                            }
                        }
                        actionButtons(summary: summary, editable: false)
                            .padding(.horizontal)
                            .padding(.bottom, 12)
                    }

                case .largeFile(let summary, let chunkCount, let headerPreview, let verifiedBlake3Hex):
                    ScrollView {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("\(summary.mime_type) • \(VaultHomeView.formatDetailBytes(summary.size_bytes)) • \(chunkCount) × 4 MiB XChaCha20-Poly1305 Blocks")
                                .font(.caption)
                                .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))

                            Text("Constant-RAM Stream Inspector (<= 8 MiB RAM • 0 Flash Temp Files • 0 Jetsam OOM)")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color(red: 0.10, green: 0.22, blue: 0.17))
                                .clipShape(Capsule())

                            Text(headerPreview)
                                .font(.system(.caption, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(12)
                                .background(Color(red: 0.09, green: 0.12, blue: 0.16))
                                .clipShape(RoundedRectangle(cornerRadius: 10))

                            if let blakeHex = verifiedBlake3Hex {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("100% AEAD Pages Authenticated • BLAKE3-256 Digest:")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                                    Text(blakeHex)
                                        .font(.system(.caption2, design: .monospaced))
                                    Button("Copy BLAKE3 Digest") {
                                        viewModel.copyPublicText(blakeHex, label: "BLAKE3-256 Digest")
                                    }
                                    .font(.caption)
                                }
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(red: 0.10, green: 0.22, blue: 0.17))
                                .clipShape(RoundedRectangle(cornerRadius: 10))
                            }

                            Button {
                                viewModel.verifyLargeItemIntegrity(id: summary.id)
                            } label: {
                                HStack {
                                    if viewModel.verifyingIntegrity {
                                        ProgressView()
                                        Text("Verifying 100% AEAD Pages + BLAKE3...")
                                    } else {
                                        Label("Verify 100% AEAD + BLAKE3 Integrity", systemImage: "checkmark.shield.fill")
                                    }
                                }
                                .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color(red: 0.18, green: 0.90, blue: 0.62))
                            .foregroundStyle(.black)
                            .disabled(viewModel.verifyingIntegrity)

                            Button {
                                onStreamExportFile(summary.id)
                            } label: {
                                Label("Stream-Export File (<= 4 MiB RAM)", systemImage: "square.and.arrow.up.fill")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .disabled(viewModel.busy || viewModel.verifyingIntegrity)

                            HStack {
                                Spacer()
                                Button(role: .destructive) {
                                    viewModel.deleteItem(id: summary.id)
                                } label: {
                                    Label("Shred", systemImage: "trash.fill")
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                        .padding()
                    }
                }
            }
            .navigationTitle(detail.summary.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { viewModel.activeDetail = nil }
                }
            }
        }
    }

    @ViewBuilder
    private func actionButtons(summary: FfiItemSummary, editable: Bool) -> some View {
        HStack(spacing: 10) {
            if editable {
                Button("Edit") { isEditing = true }
                    .buttonStyle(.borderedProminent)
            }
            Button("PQ .shvault") {
                onExportSingle(summary.id)
            }
            .buttonStyle(.bordered)

            Button("Export File") {
                onStreamExportFile(summary.id)
            }
            .buttonStyle(.bordered)

            Spacer()

            Button(role: .destructive) {
                viewModel.deleteItem(id: summary.id)
            } label: {
                Label("Shred", systemImage: "trash.fill")
            }
            .buttonStyle(.bordered)
        }
    }
}

private struct IosPqDeadDropSheet: View {
    let fingerprintHex: String?
    let ownPublicKeyB64: String?
    let singleItemId: String?
    let onCopyPublic: (String, String) -> Void
    let onExport: (String?, String?) -> Void
    let onImport: (String?) -> Void

    @State private var recipientPubKey = ""
    @State private var exportPassphrase = ""
    @State private var importPassphrase = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Active Compartment ML-KEM-768 + X25519 Identity") {
                    Text(fingerprintHex ?? "Unavailable")
                        .font(.system(.caption2, design: .monospaced))
                    HStack {
                        Button("Copy Fingerprint") {
                            if let fp = fingerprintHex { onCopyPublic("PQ Fingerprint", fp) }
                        }
                        .disabled(fingerprintHex == nil)
                        Spacer()
                        Button("Copy Public Key") {
                            if let pk = ownPublicKeyB64 { onCopyPublic("ML-KEM-768+X25519 Public Key", pk) }
                        }
                        .disabled(ownPublicKeyB64 == nil)
                    }
                }

                Section(singleItemId == nil ? "Export Full Compartment (.shvault)" : "Export Selected Item (.shvault)") {
                    TextField("Recipient ML-KEM-768+X25519 Public Key (Blank = Self)", text: $recipientPubKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    SecureField("Optional Export Passphrase (Argon2id)", text: $exportPassphrase)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    Button("Sign (ML-DSA-65 + Ed25519) & Export .shvault") {
                        let pk = recipientPubKey.trimmingCharacters(in: .whitespacesAndNewlines)
                        let pw = exportPassphrase
                        exportPassphrase = ""
                        onExport(pk.isEmpty ? nil : pk, pw.isEmpty ? nil : pw)
                    }
                    .fontWeight(.bold)
                }

                if singleItemId == nil {
                    Section("Import Signed .shvault Dead-Drop") {
                        SecureField("Export Passphrase (if passphrase-wrapped)", text: $importPassphrase)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled(true)
                        Button("Verify ML-DSA-65 Signature & Import .shvault") {
                            let pw = importPassphrase
                            importPassphrase = ""
                            onImport(pw.isEmpty ? nil : pw)
                        }
                    }
                }
            }
            .navigationTitle("PQ .shvault Dead-Drop")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }
}

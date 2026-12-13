import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

/// Counter-Forensic iOS Unlock View.
///
/// INVARIANT: NEVER auto-prompts Face ID / Touch ID on launch or foreground resume.
struct UnlockView: View {
    @ObservedObject var viewModel: StrongHoldViewModel
    @ObservedObject var privacyShield: SplashBoardPrivacyShield

    @State private var passphrase = ""
    @State private var showPassphrase = false
    @State private var useScrambledKeypad = false
    @State private var showQuickDropSheet = false

    @State private var quickDropTitle = ""
    @State private var quickDropBody = ""
    @State private var quickDropTags = "field"
    @State private var quickDropPhotoItem: PhotosPickerItem? = nil
    @State private var showQuickDropFileImporter = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Spacer().frame(height: 20)

                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("StrongHold")
                            .font(.largeTitle.bold())
                            .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                        Text("Vault Locked • RAM Zeroized")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Label(viewModel.siliconTier.rawValue, systemImage: "cpu.fill")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Color(red: 0.10, green: 0.22, blue: 0.17))
                        .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                        .clipShape(Capsule())
                }

                VStack(spacing: 14) {
                    Group {
                        if showPassphrase {
                            TextField("Vault Passphrase", text: $passphrase)
                        } else {
                            SecureField("Vault Passphrase", text: $passphrase)
                        }
                    }
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .textFieldStyle(.roundedBorder)
                    .submitLabel(.go)
                    .onSubmit {
                        performPassphraseUnlock()
                    }

                    HStack {
                        Button(showPassphrase ? "Hide" : "Show") {
                            showPassphrase.toggle()
                        }
                        .font(.caption)

                        Spacer()

                        Button {
                            useScrambledKeypad.toggle()
                        } label: {
                            Label(
                                useScrambledKeypad ? "Hide Keypad" : "Scrambled Keypad",
                                systemImage: "keyboard"
                            )
                            .font(.caption)
                        }
                        .buttonStyle(.bordered)
                    }

                    if useScrambledKeypad {
                        IosScrambledKeypadView(
                            onAppend: { ch in passphrase.append(ch) },
                            onBackspace: {
                                if !passphrase.isEmpty { passphrase.removeLast() }
                            },
                            onClear: { passphrase = "" }
                        )
                    }

                    Button {
                        performPassphraseUnlock()
                    } label: {
                        HStack {
                            if viewModel.busy {
                                ProgressView().tint(.black)
                                Text("Verifying Key Slot...")
                            } else {
                                Image(systemName: "lock.open.fill")
                                Text("Unlock Vault")
                            }
                        }
                        .font(.headline)
                        .frame(maxWidth: .infinity, minHeight: 44)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(red: 0.18, green: 0.90, blue: 0.62))
                    .foregroundStyle(.black)
                    .disabled(viewModel.busy || passphrase.isEmpty)

                    if viewModel.biometricTrapArmed {
                        Button {
                            viewModel.triggerBiometricHoneyTrap()
                        } label: {
                            Label("Unlock with Face ID / Biometrics", systemImage: "faceid")
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity, minHeight: 42)
                        }
                        .buttonStyle(.bordered)
                        .disabled(viewModel.busy)
                    }
                }
                .padding(16)
                .background(Color(red: 0.08, green: 0.10, blue: 0.14))
                .clipShape(RoundedRectangle(cornerRadius: 14))

                if viewModel.status.quick_drop_available {
                    Button {
                        showQuickDropSheet = true
                    } label: {
                        Label("Quick-Drop Into Locked Vault (PQ ML-KEM-768)", systemImage: "bolt.shield.fill")
                            .font(.subheadline.weight(.medium))
                            .frame(maxWidth: .infinity, minHeight: 40)
                    }
                    .buttonStyle(.bordered)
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
                }

                if let msg = viewModel.transientMessage {
                    Text(msg)
                        .font(.caption)
                        .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(red: 0.10, green: 0.22, blue: 0.17))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                if let err = viewModel.errorMessage {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.14))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(20)
        }
        .sheet(isPresented: $showQuickDropSheet) {
            NavigationStack {
                Form {
                    Section("Zero-Unlock PQ Quick-Drop (ML-KEM-768 + X25519)") {
                        Text("Seals urgent notes, EXIF-stripped photos, or files directly into encrypted .blk pages using only the vault's hybrid public key — zero passphrase entry in public.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        PhotosPicker(
                            selection: $quickDropPhotoItem,
                            matching: .images
                        ) {
                            Label("Quick-Drop Photo (EXIF Stripped in RAM)", systemImage: "photo.badge.plus")
                        }

                        Button {
                            showQuickDropSheet = false
                            privacyShield.beginSystemFilePickerGrace()
                            showQuickDropFileImporter = true
                        } label: {
                            Label("Quick-Drop File / PDF", systemImage: "doc.badge.plus")
                        }
                    }

                    Section("Quick-Drop Field Note") {
                        TextField("Title", text: $quickDropTitle)
                            .autocorrectionDisabled(true)
                        TextEditor(text: $quickDropBody)
                            .frame(minHeight: 100)
                            .autocorrectionDisabled(true)
                        TextField("Tags (comma-separated)", text: $quickDropTags)
                            .autocorrectionDisabled(true)

                        Button("Seal Quick-Drop Note") {
                            let t = quickDropTitle
                            let b = quickDropBody
                            let tg = quickDropTags
                            quickDropTitle = ""
                            quickDropBody = ""
                            showQuickDropSheet = false
                            viewModel.submitQuickDropNote(title: t, body: b, tagsCsv: tg)
                        }
                        .fontWeight(.bold)
                    }
                }
                .navigationTitle("PQ Quick-Drop")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { showQuickDropSheet = false }
                    }
                }
            }
        }
        .onChange(of: quickDropPhotoItem) { _, newItem in
            guard let item = newItem else { return }
            Task {
                if let rawData = try? await item.loadTransferable(type: Data.self) {
                    showQuickDropSheet = false
                    viewModel.submitQuickDropData(
                        kind: .photo,
                        title: "Quick-Drop Photo.jpg",
                        subtitle: "EXIF-Stripped PQ Quick-Drop",
                        tags: ["quick-drop"],
                        mimeType: "image/jpeg",
                        rawData: rawData
                    )
                }
                quickDropPhotoItem = nil
            }
        }
        .fileImporter(
            isPresented: $showQuickDropFileImporter,
            allowedContentTypes: [.item]
        ) { result in
            privacyShield.endSystemFilePickerGrace()
            switch result {
            case .success(let url):
                viewModel.submitQuickDropFileURL(url, asPhoto: false)
            case .failure:
                viewModel.handleDocumentPickerCancelled()
            }
        }
        .onChange(of: showQuickDropFileImporter) { _, presented in
            if !presented {
                viewModel.handleDocumentPickerCancelled()
                privacyShield.endSystemFilePickerGrace()
            }
        }
    }

    private func performPassphraseUnlock() {
        guard !passphrase.isEmpty && !viewModel.busy else { return }
        let entered = passphrase
        passphrase = ""
        viewModel.unlockWithPassphrase(entered)
    }
}

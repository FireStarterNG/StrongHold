import Security
import SwiftUI

/// Reusable Zero-Cache Scrambled Keypad bypassing iOS system soft keyboards and predictive caches.
struct IosScrambledKeypadView: View {
    let onAppend: (Character) -> Void
    let onBackspace: () -> Void
    let onClear: () -> Void

    @State private var digits: [Character] = Self.shuffledDigits()
    @State private var symbols: [Character] = Self.shuffledSymbols()
    @State private var showAlphaMode: Bool = false

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Text("Zero-Cache Scrambled Keypad (0 IME)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                Spacer()
                Button(showAlphaMode ? "123" : "abc/#") {
                    showAlphaMode.toggle()
                }
                .font(.caption)
                .buttonStyle(.bordered)

                Button("Reshuffle") {
                    digits = Self.shuffledDigits()
                    symbols = Self.shuffledSymbols()
                }
                .font(.caption)
                .buttonStyle(.bordered)
            }

            if !showAlphaMode {
                ForEach(0..<3, id: \.self) { row in
                    HStack(spacing: 8) {
                        ForEach(0..<3, id: \.self) { col in
                            let ch = digits[row * 3 + col]
                            Button {
                                onAppend(ch)
                                digits = Self.shuffledDigits()
                            } label: {
                                Text(String(ch))
                                    .font(.system(.body, design: .monospaced).bold())
                                    .frame(maxWidth: .infinity, minHeight: 38)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color(red: 0.12, green: 0.16, blue: 0.22))
                        }
                    }
                }
                HStack(spacing: 8) {
                    Button("Clear", action: onClear)
                        .frame(maxWidth: .infinity, minHeight: 38)
                        .buttonStyle(.bordered)
                    Button {
                        onAppend(digits[9])
                        digits = Self.shuffledDigits()
                    } label: {
                        Text(String(digits[9]))
                            .font(.system(.body, design: .monospaced).bold())
                            .frame(maxWidth: .infinity, minHeight: 38)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(red: 0.12, green: 0.16, blue: 0.22))

                    Button("Del", action: onBackspace)
                        .frame(maxWidth: .infinity, minHeight: 38)
                        .buttonStyle(.bordered)
                }
            } else {
                ForEach(0..<4, id: \.self) { row in
                    HStack(spacing: 4) {
                        ForEach(0..<6, id: \.self) { col in
                            let ch = symbols[row * 6 + col]
                            Button {
                                onAppend(ch)
                            } label: {
                                Text(String(ch))
                                    .font(.system(.callout, design: .monospaced).weight(.semibold))
                                    .frame(maxWidth: .infinity, minHeight: 34)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color(red: 0.12, green: 0.16, blue: 0.22))
                        }
                    }
                }
                HStack(spacing: 8) {
                    Button("Clear", action: onClear)
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.bordered)
                    Button("-") { onAppend("-") }
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.bordered)
                    Button("Del", action: onBackspace)
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.bordered)
                }
            }
        }
        .padding(12)
        .background(Color(red: 0.08, green: 0.11, blue: 0.15))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private static func shuffledDigits() -> [Character] {
        cryptoShuffle(Array("0123456789"))
    }

    private static func shuffledSymbols() -> [Character] {
        cryptoShuffle(Array("abcdefghkmnpqrstwxyz-#@!"))
    }

    private static func cryptoShuffle(_ input: [Character]) -> [Character] {
        var arr = input
        guard arr.count > 1 else { return arr }
        var randomWords = [UInt32](repeating: 0, count: arr.count)
        _ = SecRandomCopyBytes(kSecRandomDefault, arr.count * MemoryLayout<UInt32>.size, &randomWords)
        for i in stride(from: arr.count - 1, through: 1, by: -1) {
            let j = Int(randomWords[i] % UInt32(i + 1))
            arr.swapAt(i, j)
        }
        return arr
    }
}

struct ProvisioningView: View {
    @ObservedObject var viewModel: StrongHoldViewModel

    @State private var primaryPassphrase = ""
    @State private var confirmPrimary = ""
    @State private var duressPassphrase = ""
    @State private var showSecrets = false

    @State private var keypadTarget: Int? = nil // 0 = primary, 1 = confirm, 2 = duress
    @State private var armBiometricTrap = false
    @State private var showStepTwoBiometricAlert = false
    @State private var seedSampleDecoy = true
    @State private var localValidationError: String? = nil

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("StrongHold v0.2.1")
                                .font(.title2.bold())
                                .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                            Text("Post-Quantum Dual-Key Counter-Forensic Vault")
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

                    VStack(alignment: .leading, spacing: 10) {
                        Text("1. Primary Vault Passphrase (K_user)")
                            .font(.headline)
                        Text("Combined with non-exportable Secure Enclave secp256r1 ECIES secret via 128 MiB Argon2id + HKDF-SHA-512.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        secretField("Primary Passphrase", text: $primaryPassphrase)
                        secretField("Confirm Primary Passphrase", text: $confirmPrimary)

                        HStack {
                            Button(showSecrets ? "Hide Passphrases" : "Show Passphrases") {
                                showSecrets.toggle()
                            }
                            .font(.caption)

                            Spacer()

                            Button {
                                keypadTarget = (keypadTarget == nil) ? 0 : nil
                            } label: {
                                Label(
                                    keypadTarget == nil ? "Scrambled Keypad" : "Close Keypad",
                                    systemImage: "keyboard"
                                )
                                .font(.caption)
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding(14)
                    .background(Color(red: 0.08, green: 0.10, blue: 0.14))
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                    if let activeTarget = keypadTarget {
                        VStack(spacing: 8) {
                            Picker("Target Field", selection: Binding(
                                get: { activeTarget },
                                set: { keypadTarget = $0 }
                            )) {
                                Text("Primary").tag(0)
                                Text("Confirm").tag(1)
                                Text("Duress").tag(2)
                            }
                            .pickerStyle(.segmented)

                            IosScrambledKeypadView(
                                onAppend: { ch in
                                    switch keypadTarget {
                                    case 0: primaryPassphrase.append(ch)
                                    case 1: confirmPrimary.append(ch)
                                    case 2: duressPassphrase.append(ch)
                                    default: break
                                    }
                                },
                                onBackspace: {
                                    switch keypadTarget {
                                    case 0: if !primaryPassphrase.isEmpty { primaryPassphrase.removeLast() }
                                    case 1: if !confirmPrimary.isEmpty { confirmPrimary.removeLast() }
                                    case 2: if !duressPassphrase.isEmpty { duressPassphrase.removeLast() }
                                    default: break
                                    }
                                },
                                onClear: {
                                    switch keypadTarget {
                                    case 0: primaryPassphrase = ""
                                    case 1: confirmPrimary = ""
                                    case 2: duressPassphrase = ""
                                    default: break
                                    }
                                }
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        Text("2. Chameleon Decoy & Silent Duress Triggers")
                            .font(.headline)
                        Text("Optional: Configure a Duress PIN (may match your iPhone 6-digit passcode) and/or arm the Face ID / Touch ID Honey-Trap.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        secretField("Optional Duress PIN / Passphrase", text: $duressPassphrase)

                        Toggle(isOn: Binding(
                            get: { armBiometricTrap },
                            set: { requested in
                                if requested {
                                    showStepTwoBiometricAlert = true
                                } else {
                                    armBiometricTrap = false
                                }
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Arm Biometric Duress Trap")
                                    .font(.subheadline.weight(.semibold))
                                Text("Adds an 'Unlock with Face ID / Biometrics' button. ANY biometric match executes hardware-backed cryptographic erasure of Primary and opens Decoy.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        let decoyEnabled = armBiometricTrap || !duressPassphrase.isEmpty
                        Toggle(isOn: $seedSampleDecoy) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Seed Sample Decoy Items (1-Tap)")
                                    .font(.subheadline)
                                Text("Populates Decoy compartment with plausible Wi-Fi, travel, and household notes.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(!decoyEnabled)
                    }
                    .padding(14)
                    .background(Color(red: 0.08, green: 0.10, blue: 0.14))
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                    if let err = localValidationError ?? viewModel.errorMessage {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.14))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }

                    Button {
                        submitProvision()
                    } label: {
                        HStack {
                            if viewModel.busy {
                                ProgressView().tint(.black)
                                Text("Deriving 128 MiB Argon2id & ML-KEM-768 Keys...")
                            } else {
                                Image(systemName: "lock.shield.fill")
                                Text("Initialize Chameleon Dual-Key Vault")
                            }
                        }
                        .font(.headline)
                        .frame(maxWidth: .infinity, minHeight: 44)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(red: 0.18, green: 0.90, blue: 0.62))
                    .foregroundStyle(.black)
                    .disabled(viewModel.busy)
                }
                .padding(18)
            }
            .alert("Confirm Biometric Honey-Trap (Step 2 of 2)", isPresented: $showStepTwoBiometricAlert) {
                Button("I Understand — Arm Trap", role: .destructive) {
                    armBiometricTrap = true
                    seedSampleDecoy = true
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(
                    "StrongHold will NEVER auto-prompt Face ID on app launch.\n\n" +
                    "However, tapping 'Unlock with Face ID / Biometrics' and completing ANY biometric scan " +
                    "will PERMANENTLY DESTROY your Primary Secure Enclave key and execute cryptographic erasure of Primary blocks before opening the Decoy Vault."
                )
            }
        }
    }

    @ViewBuilder
    private func secretField(_ title: String, text: Binding<String>) -> some View {
        Group {
            if showSecrets {
                TextField(title, text: text)
            } else {
                SecureField(title, text: text)
            }
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled(true)
        .textFieldStyle(.roundedBorder)
    }

    private func submitProvision() {
        localValidationError = nil
        guard primaryPassphrase.count >= 4 else {
            localValidationError = "Primary passphrase must be at least 4 characters."
            return
        }
        guard primaryPassphrase == confirmPrimary else {
            localValidationError = "Primary passphrase confirmation does not match."
            return
        }
        if !duressPassphrase.isEmpty && duressPassphrase == primaryPassphrase {
            localValidationError = "Duress passphrase must differ from Primary passphrase."
            return
        }
        let p = primaryPassphrase
        let d = duressPassphrase.isEmpty ? nil : duressPassphrase
        primaryPassphrase = ""
        confirmPrimary = ""
        duressPassphrase = ""
        viewModel.provisionVault(
            primaryPassphrase: p,
            duressPassphrase: d,
            armBiometricTrap: armBiometricTrap,
            seedSampleDecoy: seedSampleDecoy && (armBiometricTrap || d != nil)
        )
    }
}

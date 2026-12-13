import Combine
import CStrongHoldFfi
import Foundation
import SwiftUI
import UIKit

/// Synchronous iOS `SplashBoard` Privacy Curtain & Lifecycle Zeroize Monitor.
///
/// Seals two critical Cellebrite / GrayKey iOS side-channels:
/// 1. Synchronously raises an opaque blackout shield on `willResignActiveNotification`
///    *before* iOS `SplashBoard` captures app-switcher multitasking PNG snapshots.
/// 2. Immediately invokes `stronghold_zeroize_now()` (`< 10 ms`) on device lock
///    (`protectedDataWillBecomeUnavailableNotification`), app backgrounding
///    (`didEnterBackgroundNotification`), or 120-second idle timeout.
@MainActor
public final class SplashBoardPrivacyShield: ObservableObject {

    @Published public private(set) var isCurtainRaised: Bool = false

    private static let inactivityTimeoutSeconds: TimeInterval = 120.0
    private static let documentPickerGraceSeconds: TimeInterval = 60.0

    private var observers: [NSObjectProtocol] = []
    private var idleTimer: Timer?
    private var pickerGraceExpiryWorkItem: DispatchWorkItem?
    private var pickerGraceActive: Bool = false
    private var isBackgrounded: Bool = false
    private var documentPickerGraceUntil: Date = .distantPast
    private var isTransferActive: Bool = false
    private let onZeroizeTriggered: () -> Void
    private let onWillResignActiveScrub: () -> Void

    public init(
        onZeroizeTriggered: @escaping () -> Void,
        onWillResignActiveScrub: @escaping () -> Void = {}
    ) {
        self.onZeroizeTriggered = onZeroizeTriggered
        self.onWillResignActiveScrub = onWillResignActiveScrub
        registerLifecycleHooks()
        resetInactivityTimer()
    }

    deinit {
        idleTimer?.invalidate()
        pickerGraceExpiryWorkItem?.cancel()
        let center = NotificationCenter.default
        for obs in observers {
            center.removeObserver(obs)
        }
    }

    public func beginSystemFilePickerGrace() {
        pickerGraceExpiryWorkItem?.cancel()
        pickerGraceActive = true
        documentPickerGraceUntil = Date().addingTimeInterval(Self.documentPickerGraceSeconds)
        let work = DispatchWorkItem { [weak self] in
            MainActor.assumeIsolated {
                guard let self = self else { return }
                self.pickerGraceExpiryWorkItem = nil
                if self.pickerGraceActive && Date() >= self.documentPickerGraceUntil {
                    self.pickerGraceActive = false
                    self.documentPickerGraceUntil = .distantPast
                    if self.isBackgrounded {
                        self.forceImmediateLockAndZeroize()
                    }
                }
            }
        }
        pickerGraceExpiryWorkItem = work
        DispatchQueue.main.asyncAfter(
            deadline: .now() + Self.documentPickerGraceSeconds,
            execute: work
        )
    }

    public func endSystemFilePickerGrace() {
        pickerGraceExpiryWorkItem?.cancel()
        pickerGraceExpiryWorkItem = nil
        pickerGraceActive = false
        documentPickerGraceUntil = .distantPast
        resetInactivityTimer()
    }

    public func beginDocumentPickerFlow() {
        beginSystemFilePickerGrace()
    }

    public func endDocumentPickerFlow() {
        endSystemFilePickerGrace()
    }

    public func recordUserActivity() {
        resetInactivityTimer()
    }

    /// Suspends ONLY the 120-second idle timer and prevents display auto-lock while an encrypted
    /// stream import, export, or 2 GiB BLAKE3 integrity verification is actively running.
    /// Hardware power-button lock (`protectedDataWillBecomeUnavailableNotification`) and app
    /// backgrounding (`didEnterBackgroundNotification`) still zeroize immediately!
    public func setTransferActive(_ active: Bool) {
        isTransferActive = active
        UIApplication.shared.isIdleTimerDisabled = active
        if active {
            idleTimer?.invalidate()
            idleTimer = nil
        } else {
            resetInactivityTimer()
        }
    }

    public func forceImmediateLockAndZeroize() {
        pickerGraceExpiryWorkItem?.cancel()
        pickerGraceExpiryWorkItem = nil
        pickerGraceActive = false
        documentPickerGraceUntil = .distantPast
        if isTransferActive {
            isTransferActive = false
            UIApplication.shared.isIdleTimerDisabled = false
        }
        idleTimer?.invalidate()
        idleTimer = nil
        // Invoke `onZeroizeTriggered()` first so `StrongHoldViewModel.uiEpoch` increments
        // BEFORE `stronghold_zeroize_now()` executes, followed by an idempotent native wipe.
        onZeroizeTriggered()
        stronghold_zeroize_now()
    }

    private func registerLifecycleHooks() {
        let center = NotificationCenter.default

        // Synchronous main-thread observer runs before SplashBoard snapshot capture
        // and immediately scrubs UIPasteboard on resign-active transitions.
        observers.append(
            center.addObserver(
                forName: UIApplication.willResignActiveNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.isCurtainRaised = true
                    self?.onWillResignActiveScrub()
                }
            }
        )

        observers.append(
            center.addObserver(
                forName: UIApplication.didBecomeActiveNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self = self else { return }
                    let wasBackgrounded = self.isBackgrounded
                    self.isBackgrounded = false
                    if wasBackgrounded && self.pickerGraceActive && Date() >= self.documentPickerGraceUntil {
                        self.forceImmediateLockAndZeroize()
                        self.isCurtainRaised = false
                        return
                    }
                    self.isCurtainRaised = false
                    self.resetInactivityTimer()
                }
            }
        )

        // Device lock / screen off -> unconditional < 10 ms RAM wipe
        observers.append(
            center.addObserver(
                forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.isCurtainRaised = true
                    self?.forceImmediateLockAndZeroize()
                }
                stronghold_zeroize_now()
            }
        )

        // App backgrounded -> < 10 ms RAM wipe unless system Files picker is mid-flight
        observers.append(
            center.addObserver(
                forName: UIApplication.didEnterBackgroundNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self = self else { return }
                    self.isBackgrounded = true
                    self.isCurtainRaised = true
                    self.onWillResignActiveScrub()
                    if !self.pickerGraceActive || Date() >= self.documentPickerGraceUntil {
                        self.forceImmediateLockAndZeroize()
                    }
                }
            }
        )
    }

    private func resetInactivityTimer() {
        idleTimer?.invalidate()
        idleTimer = nil
        guard !isTransferActive else { return }
        idleTimer = Timer.scheduledTimer(
            withTimeInterval: Self.inactivityTimeoutSeconds,
            repeats: false
        ) { [weak self] _ in
            Task { @MainActor in
                self?.forceImmediateLockAndZeroize()
                stronghold_zeroize_now()
            }
        }
    }
}

/// Opaque full-screen blackout overlay preventing multitasking app-switcher leaks.
public struct PrivacyBlackoutCurtainView: View {
    public init() {}

    public var body: some View {
        ZStack {
            Color(red: 0.04, green: 0.06, blue: 0.08)
                .ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 48, weight: .bold))
                    .foregroundStyle(Color(red: 0.18, green: 0.90, blue: 0.62))
                Text("StrongHold")
                    .font(.title2.bold())
                    .foregroundStyle(.white)
                Text("Protected Viewport")
                    .font(.caption)
                    .foregroundStyle(.gray)
            }
        }
    }
}

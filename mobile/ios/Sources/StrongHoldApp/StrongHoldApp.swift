import SwiftUI

@main
struct StrongHoldApp: App {
    @StateObject private var viewModel = StrongHoldViewModel()

    var body: some Scene {
        WindowGroup {
            StrongHoldRootContainer(viewModel: viewModel)
                .preferredColorScheme(.dark)
        }
    }
}

private struct StrongHoldRootContainer: View {
    @ObservedObject var viewModel: StrongHoldViewModel
    @StateObject private var privacyShield: SplashBoardPrivacyShield

    init(viewModel: StrongHoldViewModel) {
        self.viewModel = viewModel
        _privacyShield = StateObject(
            wrappedValue: SplashBoardPrivacyShield(
                onZeroizeTriggered: {
                    viewModel.lockAndZeroizeImmediate()
                },
                onWillResignActiveScrub: {
                    viewModel.scrubClipboardImmediate()
                }
            )
        )
    }

    var body: some View {
        ZStack {
            Color(red: 0.04, green: 0.06, blue: 0.08)
                .ignoresSafeArea()

            if !viewModel.ready {
                ProgressView("Initializing StrongHold...")
                    .tint(Color(red: 0.18, green: 0.90, blue: 0.62))
            } else if !viewModel.status.initialized {
                ProvisioningView(viewModel: viewModel)
            } else if !viewModel.status.unlocked {
                UnlockView(
                    viewModel: viewModel,
                    privacyShield: privacyShield
                )
            } else {
                VaultHomeView(
                    viewModel: viewModel,
                    privacyShield: privacyShield
                )
            }

            if privacyShield.isCurtainRaised {
                PrivacyBlackoutCurtainView()
                    .transition(.identity)
                    .zIndex(999)
            }
        }
        .onAppear {
            viewModel.attachPrivacyShield(privacyShield)
        }
        .onChange(of: viewModel.isTransferOrVerifyActive) { _, active in
            privacyShield.setTransferActive(active)
        }
        .simultaneousGesture(
            DragGesture(minimumDistance: 0)
                .onChanged { _ in
                    privacyShield.recordUserActivity()
                }
        )
    }
}

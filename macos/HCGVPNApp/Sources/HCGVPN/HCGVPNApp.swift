import AppKit
import HCGVPNKit
import SwiftUI

/// Applies the shared environment and the dark command palette to a window.
@MainActor
struct HCGWindow<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .environmentObject(AppModel.shared.vpn)
            .environmentObject(AppModel.shared.profiles)
            .environmentObject(AppModel.shared.admin)
            .preferredColorScheme(.dark)
    }
}

@main
struct HCGVPNApp: App {
    var body: some Scene {
        WindowGroup("HCG VPN", id: "main") {
            HCGWindow {
                RootView()
                    .frame(minWidth: 940, minHeight: 620)
            }
        }
        .defaultSize(width: 1180, height: 800)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}

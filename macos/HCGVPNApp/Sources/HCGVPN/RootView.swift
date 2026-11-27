import HCGVPNKit
import SwiftUI

enum AppSection: String, CaseIterable, Identifiable, Hashable {
    case connection, profiles, diagnostics, administration, about

    var id: String { rawValue }

    var title: String {
        switch self {
        case .connection: return "Connection"
        case .profiles: return "Profiles"
        case .diagnostics: return "Diagnostics"
        case .administration: return "Administration"
        case .about: return "Settings & About"
        }
    }

    var icon: String {
        switch self {
        case .connection: return "network.badge.shield.half.filled"
        case .profiles: return "person.crop.rectangle.stack"
        case .diagnostics: return "stethoscope"
        case .administration: return "server.rack"
        case .about: return "info.circle"
        }
    }
}

/// The main window: a persistent sidebar and the selected section.
@MainActor
struct RootView: View {
    @EnvironmentObject private var vpn: VPNController
    @State private var selection: AppSection? = .connection

    var body: some View {
        NavigationSplitView {
            Sidebar(selection: $selection)
                .navigationSplitViewColumnWidth(min: 210, ideal: 230, max: 280)
        } detail: {
            detail(selection ?? .connection)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .background(HCG.obsidian)
                .navigationTitle((selection ?? .connection).title)
        }
        .tint(HCG.cyan)
        .task { vpn.startPolling() }
    }

    @ViewBuilder private func detail(_ s: AppSection) -> some View {
        switch s {
        case .connection: ConnectionSection(goToProfiles: { selection = .profiles })
        case .profiles: ProfilesSection()
        case .diagnostics: DiagnosticsSection()
        case .administration: AdministrationSection()
        case .about: AboutSection()
        }
    }
}

@MainActor
struct Sidebar: View {
    @Binding var selection: AppSection?
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        VStack(spacing: 0) {
            Brand()
            List(selection: $selection) {
                ForEach(AppSection.allCases) { s in
                    Label(s.title, systemImage: s.icon).tag(s)
                }
            }
            .listStyle(.sidebar)
            .scrollContentBackground(.hidden)
            footer
        }
        .background(ZStack { HCG.obsidian; BrushedMetal(opacity: 0.5) })
    }

    private var footer: some View {
        let state = vpn.status?.state ?? .disconnected
        return HStack(spacing: 8) {
            Circle().fill(StateStyle.color(state)).frame(width: 8, height: 8).accessibilityHidden(true)
            Text(footerText(state))
                .font(.caption)
                .foregroundColor(HCG.textDim)
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .overlay(alignment: .top) { Rectangle().fill(HCG.edge).frame(height: 1) }
        .accessibilityElement(children: .combine)
    }

    private func footerText(_ state: TunnelState) -> String {
        if case .unavailable = vpn.availability { return "Helper not available" }
        return "VPN: \(StateStyle.title(state))"
    }
}

/// Wordmark and tagline.
@MainActor
struct Brand: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundColor(HCG.cyan)
                    .accessibilityHidden(true)
                Text("HCG VPN")
                    .font(.system(size: 20, weight: .bold))
                    .tracking(1.5)
                    .foregroundColor(HCG.text)
            }
            Text(HCGVPNProduct.tagline)
                .font(.system(size: 9, weight: .semibold))
                .tracking(1.1)
                .foregroundColor(HCG.textDim)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 16)
        .padding(.top, 18)
        .padding(.bottom, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            LinearGradient(colors: [HCG.obsidianHigh, HCG.obsidian], startPoint: .topTrailing, endPoint: .bottomLeading)
        )
        .overlay(alignment: .bottom) { Rectangle().fill(HCG.metal).frame(height: 1).opacity(0.7) }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("HCG VPN. Private networks. Connected possibilities.")
    }
}

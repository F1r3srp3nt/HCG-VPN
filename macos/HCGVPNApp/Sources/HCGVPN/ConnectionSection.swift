import HCGVPNKit
import SwiftUI

@MainActor
struct ConnectionSection: View {
    var goToProfiles: () -> Void
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var profiles: ProfilesModel

    var body: some View {
        SectionPage(title: "Connection",
                    subtitle: "Connect this Mac to a workspace. Only the workspace's own addresses use the tunnel.") {
            HelperAvailabilityPanel()
            if let e = vpn.lastError {
                ErrorLine(message: e) { vpn.lastError = nil }
            }
            profilePanel
            StatusPanel()
            RoutingPanel(summary: routing, fromLiveStatus: liveRouting)
        }
        .onAppear { profiles.reload() }
    }

    // MARK: profile + connect

    private var verifiedProfiles: [StoredProfile] { profiles.profiles.filter(\.isVerified) }

    @ViewBuilder private var profilePanel: some View {
        Panel(title: "Profile", systemImage: "person.crop.rectangle") {
            if verifiedProfiles.isEmpty {
                Note(title: "No profile yet",
                     detail: "Join a workspace with an invitation from your administrator, or import a profile, in Profiles.",
                     systemImage: "tray")
                Button("Open Profiles", action: goToProfiles)
            } else {
                Picker("Workspace", selection: $profiles.selectedID) {
                    ForEach(verifiedProfiles) { p in
                        Text("\(p.workspaceName) — \(p.profile?.device.name ?? p.id)").tag(Optional(p.id))
                    }
                }
                .frame(maxWidth: 520)
                .disabled(vpn.isUp || vpn.busy)
                if let p = profiles.selected {
                    Field(label: "Gateway", value: p.profile?.gateway.endpoint, mono: true)
                    Field(label: "Device", value: p.profile.map { "\($0.device.name) (\($0.device.id))" })
                    if !profiles.hasKey(p) {
                        Note(title: "No private key on this Mac",
                             detail: "This profile was imported without its device key, so it cannot connect here. Join the workspace with a new invitation to enroll this Mac.",
                             systemImage: "key.slash", color: HCG.warn)
                    }
                }
                connectButtons
            }
        }
    }

    @ViewBuilder private var connectButtons: some View {
        HStack(spacing: 12) {
            if vpn.isUp {
                Button {
                    Task { await vpn.disconnect() }
                } label: {
                    Label("Disconnect", systemImage: "stop.circle")
                }
                .controlSize(.large)
            } else {
                Button {
                    if let p = profiles.selected { Task { await vpn.connect(p) } }
                } label: {
                    Label("Connect", systemImage: "play.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!canConnect)
            }
            if vpn.busy { ProgressView().controlSize(.small) }
            Spacer()
        }
        .padding(.top, 4)
    }

    private var canConnect: Bool {
        guard let p = profiles.selected, p.isVerified, profiles.hasKey(p), !vpn.busy else { return false }
        if case .unavailable = vpn.availability { return false }
        return true
    }

    // MARK: routing source

    private var liveRouting: Bool { vpn.isUp && !(vpn.status?.routes.isEmpty ?? true) }

    private var routing: RoutingSummary? {
        if liveRouting, let s = vpn.status { return RoutingSummary(status: s) }
        if let p = profiles.selected?.verified?.profile { return RoutingSummary(profile: p) }
        return nil
    }
}

/// Explains, plainly, when the root helper cannot be reached.
@MainActor
struct HelperAvailabilityPanel: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        switch vpn.availability {
        case .unavailable(let e):
            Panel(title: "Helper", systemImage: "exclamationmark.shield") {
                Note(title: title(e), detail: e.errorDescription ?? "", systemImage: "wrench.and.screwdriver", color: HCG.warn)
                Text("Connecting needs the HCG VPN helper, which runs as root to create the tunnel interface and routes. It is installed once by an administrator with explicit sudo commands; this app never installs it or asks for your password. See “Install the helper” in docs/MACOS-APP.md.")
                    .font(.callout)
                    .foregroundColor(HCG.textDim)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Check again") { Task { await vpn.refresh() } }
            }
        case .failed(let m):
            ErrorLine(message: "The helper answered unexpectedly: \(m)")
        case .available, .unknown:
            EmptyView()
        }
    }

    private func title(_ e: HelperError) -> String {
        switch e {
        case .notInstalled: return "The HCG VPN helper is not installed"
        case .notRunning: return "The HCG VPN helper is not running"
        case .permissionDenied: return "This account may not use the helper"
        default: return "The helper is not available"
        }
    }
}

@MainActor
struct StatusPanel: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        let s = vpn.status
        let state = s?.state ?? .disconnected
        Panel(title: "Status", systemImage: "waveform.path.ecg",
              trailing: AnyView(Button { Task { await vpn.refresh() } } label: { Image(systemName: "arrow.clockwise") }
                  .buttonStyle(.borderless).accessibilityLabel("Refresh status"))) {
            HStack(spacing: 10) {
                Image(systemName: StateStyle.icon(state))
                    .font(.title2)
                    .foregroundColor(StateStyle.color(state))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(StateStyle.title(state)).font(.headline).foregroundColor(HCG.text)
                    Text(s?.detail.isEmpty == false ? s!.detail : StateStyle.detail(state))
                        .font(.callout).foregroundColor(HCG.textDim)
                }
                Spacer()
                if vpn.statusFromFile { Badge(text: "FROM STATUS FILE", color: HCG.warn) }
            }
            .accessibilityElement(children: .combine)
            Divider().overlay(HCG.edge)
            Field(label: "Workspace", value: s?.workspace.map { "\($0.displayName) (\($0.id))" })
            Field(label: "Interface", value: s?.interface, mono: true)
            Field(label: "Addresses", value: s.map { $0.addresses.joined(separator: ", ") }, mono: true)
            Field(label: "Gateway", value: s?.gateway?.endpoint, mono: true)
            Field(label: "Last handshake", value: Fmt.relative(s?.lastHandshakeAt), unavailable: "No handshake yet")
            Field(label: "Received", value: s.map { Fmt.bytes($0.rxBytes) })
            Field(label: "Sent", value: s.map { Fmt.bytes($0.txBytes) })
            Field(label: "Updated", value: Fmt.date(s?.updatedAt))
        }
    }
}

/// What uses the tunnel, and the plain statement that nothing else does.
@MainActor
struct RoutingPanel: View {
    let summary: RoutingSummary?
    let fromLiveStatus: Bool

    var body: some View {
        Panel(title: "What goes through the VPN", systemImage: "arrow.triangle.branch",
              trailing: AnyView(Badge(text: fromLiveStatus ? "LIVE" : "FROM PROFILE",
                                      color: fromLiveStatus ? HCG.ok : HCG.textDim))) {
            if let r = summary {
                Text(r.routesStatement).foregroundColor(HCG.text).fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(r.tunnelRoutes, id: \.self) { route in
                        HStack(spacing: 8) {
                            Image(systemName: "arrow.right.circle").foregroundColor(HCG.cyan).accessibilityHidden(true)
                            Text(route).font(HCG.mono).foregroundColor(HCG.text).textSelection(.enabled)
                            if r.mailRoutes.contains(route) { Badge(text: "HCG MAIL") }
                        }
                    }
                }
                .padding(.leading, 4)
                Divider().overlay(HCG.edge)
                Field(label: "DNS servers", value: r.dnsServers.joined(separator: ", "), unavailable: "None", mono: true)
                Field(label: "Match domains", value: r.matchDomains.joined(separator: ", "), unavailable: "None", mono: true)
                Text(r.dnsStatement).font(.callout).foregroundColor(HCG.textDim).fixedSize(horizontal: false, vertical: true)
                Divider().overlay(HCG.edge)
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "checkmark.shield").foregroundColor(HCG.ok).accessibilityHidden(true)
                    Text(RoutingSummary.everythingElseStatement)
                        .font(.callout.weight(.medium))
                        .foregroundColor(HCG.text)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else {
                Note(title: "No routes to show", detail: "Select a verified profile to see exactly which destinations it routes through the tunnel.")
            }
        }
    }
}

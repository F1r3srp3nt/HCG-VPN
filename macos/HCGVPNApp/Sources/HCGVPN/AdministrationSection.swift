import HCGVPNKit
import SwiftUI

/// For gateway administrators: the management API with a bearer token.
@MainActor
struct AdministrationSection: View {
    @EnvironmentObject private var admin: AdminModel
    @State private var tokenText = ""
    @State private var revoking: Device?
    @State private var revokeReason = ""
    @State private var removeSubject = ""
    @State private var confirmRemove = false
    @State private var inviting = false

    var body: some View {
        SectionPage(title: "Administration",
                    subtitle: "For gateway administrators. Requests go only to the management server you pin here.") {
            if let e = admin.error { ErrorLine(message: e) { admin.error = nil } }
            if let n = admin.notice {
                Note(title: "Done", detail: n, systemImage: "checkmark.circle.fill", color: HCG.ok)
            }
            if admin.isConnected {
                connectedHeader
                workspacesPanel
                devicesPanel
                membersPanel
                GatewayHealthPanel()
                AuditPanel()
            } else {
                connectForm
            }
        }
        .sheet(isPresented: $inviting) { InviteSheet(isPresented: $inviting) }
        .sheet(item: $revoking) { d in revokeSheet(d) }
        .confirmationDialog("Remove \(removeSubject) from \(admin.selectedWorkspace ?? "")?", isPresented: $confirmRemove) {
            Button("Remove and revoke their devices", role: .destructive) {
                let s = removeSubject
                Task { await admin.removeMember(subject: s); removeSubject = "" }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every device this person enrolled in the workspace is revoked immediately. They need a new invitation to return.")
        }
    }

    // MARK: connect

    private var connectForm: some View {
        Panel(title: "Connect to a gateway", systemImage: "server.rack") {
            Text("Enter the gateway's management address and the SHA-256 fingerprint of its TLS key (shown by the gateway when it starts). The connection is accepted only if the server's key matches the fingerprint.")
                .font(.callout).foregroundColor(HCG.textDim).fixedSize(horizontal: false, vertical: true)
            labeled("Management URL") {
                TextField("https://192.0.2.1:7443", text: $admin.apiText).textFieldStyle(.roundedBorder)
            }
            labeled("TLS fingerprint") {
                TextField("64 hex characters", text: $admin.fpText).textFieldStyle(.roundedBorder).font(HCG.monoSmall)
            }
            labeled("Admin token") {
                SecureField(admin.hasSavedToken ? "Saved in Keychain (leave empty to use it)" : "Administrator token",
                            text: $tokenText)
                    .textFieldStyle(.roundedBorder)
            }
            Text("The token is stored in your Keychain (this Mac only, never synced) and sent only to the pinned server.")
                .font(.caption).foregroundColor(HCG.textFaint)
            HStack {
                Spacer()
                if admin.loading { ProgressView().controlSize(.small) }
                Button("Connect") {
                    let t = tokenText
                    tokenText = ""
                    Task { await admin.connect(newToken: t) }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(admin.loading)
            }
        }
    }

    private func labeled<V: View>(_ label: String, @ViewBuilder _ field: () -> V) -> some View {
        HStack {
            Text(label).foregroundColor(HCG.textDim).frame(width: 130, alignment: .leading)
            field()
        }
    }

    private var connectedHeader: some View {
        Panel(title: "Signed in", systemImage: "person.badge.key",
              trailing: AnyView(HStack {
                  Button { Task { await admin.refreshAll() } } label: { Image(systemName: "arrow.clockwise") }
                      .buttonStyle(.borderless).accessibilityLabel("Refresh")
                  Menu("Disconnect") {
                      Button("Disconnect") { admin.disconnect(forgetToken: false) }
                      Button("Disconnect and forget token") { admin.disconnect(forgetToken: true) }
                  }
                  .fixedSize()
              })) {
            Field(label: "Server", value: admin.client?.baseURL.absoluteString, mono: true)
            Field(label: "Subject", value: admin.whoami?.subject)
            Field(label: "Authority", value: admin.whoami?.authority)
            Field(label: "Permissions", value: permissionsText)
        }
    }

    private var permissionsText: String? {
        guard let p = admin.whoami?.permissions, !p.isEmpty else { return nil }
        return p.keys.sorted().map { "\($0): \(p[$0]!.joined(separator: ", "))" }.joined(separator: "\n")
    }

    // MARK: workspaces + devices

    private var workspacesPanel: some View {
        Panel(title: "Workspaces", systemImage: "square.stack.3d.up") {
            if admin.workspaces.isEmpty {
                Note(title: "No workspaces", detail: "This token cannot manage devices in any workspace.")
            } else {
                Picker("Workspace", selection: $admin.selectedWorkspace) {
                    ForEach(admin.workspaces) { w in Text("\(w.displayName) (\(w.id))").tag(Optional(w.id)) }
                }
                .frame(maxWidth: 480)
                .onChange(of: admin.selectedWorkspace) { _ in Task { await admin.loadDevices() } }
                if let w = admin.workspaces.first(where: { $0.id == admin.selectedWorkspace }) {
                    Field(label: "Subnet", value: w.subnet, mono: true)
                    Field(label: "Gateway address", value: "\(w.gatewayAddress) port \(w.listenPort)", mono: true)
                    Field(label: "DNS domain", value: w.dnsDomain, mono: true)
                    Field(label: "Devices", value: "\(w.activeDevices) active, \(w.revokedDevices) revoked")
                    Field(label: "Peer to peer", value: w.allowPeerToPeer ? "Allowed" : "Not allowed")
                    Field(label: "Device trust", value: w.requireDeviceTrust ? "Required" : "Not required")
                    Field(label: "Resources", value: w.resources.map { r in
                        "\(r.name): \(r.cidr) \(r.protocolName) \(r.ports.map(String.init).joined(separator: ","))"
                    }.joined(separator: "\n"), unavailable: "None", mono: true)
                }
                HStack {
                    Spacer()
                    Button { inviting = true } label: { Label("Create invitation…", systemImage: "envelope.badge") }
                        .disabled(admin.selectedWorkspace == nil || !admin.can(Permission.collaboratorsInvite))
                }
            }
        }
    }

    private var devicesPanel: some View {
        Panel(title: "Devices", systemImage: "laptopcomputer.and.iphone") {
            if let e = admin.devicesError { ErrorLine(message: e) }
            if admin.devices.isEmpty {
                Note(title: "No devices", detail: "No device has enrolled in this workspace yet.")
            }
            ForEach(admin.devices) { d in
                DeviceRow(device: d, canRevoke: admin.can(Permission.devicesManage)) {
                    revokeReason = ""
                    revoking = d
                }
                Divider().overlay(HCG.edge)
            }
        }
    }

    private var membersPanel: some View {
        Panel(title: "Remove a collaborator", systemImage: "person.crop.circle.badge.minus") {
            Text("Removes the person from the selected workspace and revokes all of their devices there.")
                .font(.callout).foregroundColor(HCG.textDim)
            HStack {
                TextField("collaborator@example.com", text: $removeSubject).textFieldStyle(.roundedBorder)
                Button("Remove…", role: .destructive) { confirmRemove = true }
                    .disabled(removeSubject.trimmingCharacters(in: .whitespaces).isEmpty
                              || admin.selectedWorkspace == nil
                              || !admin.can(Permission.collaboratorsInvite))
            }
        }
    }

    private func revokeSheet(_ d: Device) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Revoke \(d.name.isEmpty ? d.id : d.name)?").font(.title2.weight(.semibold))
            Text("The device is removed from the gateway immediately and can never be re-activated. The person must enroll a new key with a new invitation.")
                .foregroundColor(HCG.textDim).fixedSize(horizontal: false, vertical: true)
            Field(label: "Device", value: d.id, mono: true)
            Field(label: "Subject", value: d.subject)
            Field(label: "Address", value: d.address, mono: true)
            TextField("Reason (recorded in the audit log)", text: $revokeReason).textFieldStyle(.roundedBorder)
            HStack {
                Button("Cancel") { revoking = nil }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Revoke device", role: .destructive) {
                    let reason = revokeReason.trimmingCharacters(in: .whitespaces)
                    revoking = nil
                    Task { await admin.revoke(d, reason: reason.isEmpty ? "revoked by administrator" : reason) }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 520)
        .background(HCG.obsidianRaised)
    }
}

@MainActor
struct DeviceRow: View {
    let device: Device
    let canRevoke: Bool
    let revoke: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: device.status == .active ? "checkmark.shield" : "xmark.shield")
                .foregroundColor(device.status == .active ? HCG.ok : HCG.textFaint)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(device.name.isEmpty ? device.id : device.name).foregroundColor(HCG.text)
                    Badge(text: device.status.rawValue.uppercased(), color: device.status == .active ? HCG.ok : HCG.textFaint)
                    if !device.platform.isEmpty { Badge(text: device.platform.uppercased(), color: HCG.textDim) }
                }
                Text("\(device.subject) · \(device.address) · \(device.id)")
                    .font(HCG.monoSmall).foregroundColor(HCG.textDim).textSelection(.enabled)
                Text("Last handshake: \(Fmt.relative(device.lastHandshakeAt) ?? "never")")
                    .font(.caption).foregroundColor(HCG.textFaint)
                if device.status == .revoked {
                    Text("Revoked \(Fmt.date(device.revokedAt) ?? "")\(device.revokedReason.isEmpty ? "" : ": \(device.revokedReason)")")
                        .font(.caption).foregroundColor(HCG.textFaint)
                }
            }
            Spacer()
            if device.status == .active {
                Button("Revoke…", role: .destructive, action: revoke).disabled(!canRevoke)
            }
        }
        .padding(.vertical, 4)
    }
}

/// Creates an invitation and shows it exactly once.
@MainActor
struct InviteSheet: View {
    @Binding var isPresented: Bool
    @EnvironmentObject private var admin: AdminModel
    @State private var subject = ""
    @State private var ttl = 15
    @State private var created: InvitationCreated?
    @State private var error: String?
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Invite a collaborator to \(admin.selectedWorkspace ?? "")").font(.title2.weight(.semibold))
            if let c = created {
                Note(title: "Invitation created — it is shown only once",
                     detail: "Send it to the person over a channel you trust. It works once and expires \(Fmt.relative(c.expiresAt) ?? "soon"). When you close this window it cannot be shown again.",
                     systemImage: "exclamationmark.lock", color: HCG.warn)
                Text(c.invitation)
                    .font(HCG.monoSmall)
                    .foregroundColor(HCG.text)
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6).fill(HCG.obsidian))
                HStack {
                    CopyButton(title: "Copy invitation") { c.invitation }
                    Spacer()
                    Button("Done") { created = nil; isPresented = false }.keyboardShortcut(.defaultAction)
                }
            } else {
                TextField("Person's identity (e-mail or subject)", text: $subject).textFieldStyle(.roundedBorder)
                Stepper("Expires after \(ttl) minutes", value: $ttl, in: 5...1440, step: 5)
                Text("Invitations expire after 15 minutes by default and at most 24 hours.")
                    .font(.caption).foregroundColor(HCG.textFaint)
                if let error { ErrorLine(message: error) }
                HStack {
                    Button("Cancel") { isPresented = false }.keyboardShortcut(.cancelAction)
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    Button("Create invitation") { create() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(working || subject.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .padding(24)
        .frame(width: 600)
        .background(HCG.obsidianRaised)
    }

    private func create() {
        working = true
        error = nil
        let s = subject.trimmingCharacters(in: .whitespaces)
        let minutes = ttl
        Task {
            defer { working = false }
            do {
                created = try await admin.createInvitation(subject: s, ttlMinutes: minutes)
            } catch {
                self.error = Fmt.message(error)
            }
        }
    }
}

@MainActor
struct GatewayHealthPanel: View {
    @EnvironmentObject private var admin: AdminModel

    var body: some View {
        Panel(title: "Gateway health", systemImage: "heart.text.square") {
            if let h = admin.health {
                HStack(spacing: 8) {
                    Badge(text: h.status.uppercased(), color: h.status == "ok" ? HCG.ok : HCG.warn)
                    Text(h.gatewayId).font(HCG.monoSmall).foregroundColor(HCG.textDim)
                    Spacer()
                    Text(Fmt.date(h.checkedAt) ?? "").font(.caption).foregroundColor(HCG.textFaint)
                }
                Field(label: "IP forwarding", value: h.ipForwarding ? "On" : "Off")
                Field(label: "Firewall", value: h.firewall.map { "\($0.backend), \($0.loaded ? "loaded" : "NOT loaded")" })
                ForEach(h.interfaces, id: \.name) { i in
                    Field(label: i.name,
                          value: "\(i.up ? "up" : "DOWN") · port \(i.listenPort) · \(i.peersWithRecentHandshake)/\(i.peers) peers with recent handshake · DNS \(i.dnsListening ? "listening" : "NOT listening")",
                          mono: true)
                }
                if !h.problems.isEmpty {
                    ForEach(Array(h.problems.enumerated()), id: \.offset) { _, p in
                        Label(p.description, systemImage: "exclamationmark.triangle").foregroundColor(HCG.warn)
                    }
                }
            } else if let e = admin.healthError {
                Note(title: "Gateway health unavailable", detail: e)
            } else {
                Note(title: "Not loaded", detail: "Refresh to load gateway health.")
            }
        }
    }
}

@MainActor
struct AuditPanel: View {
    @EnvironmentObject private var admin: AdminModel

    var body: some View {
        Panel(title: "Audit log", systemImage: "list.bullet.rectangle") {
            if let e = admin.auditError {
                Note(title: "Audit log unavailable", detail: e)
            } else if admin.audit.isEmpty {
                Note(title: "No events", detail: "Nothing has been recorded yet.")
            } else {
                ForEach(Array(admin.audit.enumerated()), id: \.offset) { _, ev in
                    HStack(alignment: .top, spacing: 10) {
                        Text(Fmt.date(ev.at) ?? "").font(.caption).foregroundColor(HCG.textFaint).frame(width: 170, alignment: .leading)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(ev.action).font(HCG.monoSmall).foregroundColor(HCG.cyan)
                            Text([ev.actor, ev.workspace, ev.target].filter { !$0.isEmpty }.joined(separator: " · "))
                                .font(.callout).foregroundColor(HCG.text)
                            if !ev.detail.isEmpty { Text(ev.detail).font(.caption).foregroundColor(HCG.textDim) }
                        }
                        Spacer()
                    }
                    .textSelection(.enabled)
                }
            }
        }
    }
}

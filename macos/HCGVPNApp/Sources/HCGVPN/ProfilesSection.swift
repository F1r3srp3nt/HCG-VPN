import AppKit
import HCGVPNKit
import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct ProfilesSection: View {
    @EnvironmentObject private var profiles: ProfilesModel
    @EnvironmentObject private var vpn: VPNController
    @State private var joining = false
    @State private var importing: ImportCandidate?
    @State private var pendingDelete: StoredProfile?
    @State private var error: String?

    var body: some View {
        SectionPage(title: "Profiles",
                    subtitle: "A profile holds everything needed to connect except this Mac's private key, which stays in your Keychain.") {
            HStack(spacing: 12) {
                Button { joining = true } label: { Label("Join with invitation…", systemImage: "envelope.open") }
                    .buttonStyle(.borderedProminent)
                Button { chooseImport() } label: { Label("Import…", systemImage: "square.and.arrow.down") }
                Spacer()
            }
            if let error { ErrorLine(message: error) { self.error = nil } }
            if profiles.profiles.isEmpty {
                Panel(title: "No profiles", systemImage: "tray") {
                    Note(title: "This Mac has not joined a workspace yet",
                         detail: "Ask your administrator for an invitation (it starts with hcgvpn1: and expires within minutes), then choose Join with invitation.")
                }
            }
            ForEach(profiles.profiles) { p in
                ProfileCard(profile: p, hasKey: profiles.hasKey(p), isSelected: p.id == profiles.selectedID,
                            select: { profiles.selectedID = p.id },
                            export: { export(p) },
                            delete: { pendingDelete = p })
            }
        }
        .onAppear { profiles.reload() }
        .sheet(isPresented: $joining) { JoinSheet(isPresented: $joining) }
        .sheet(item: $importing) { c in ImportSheet(candidate: c) { importing = nil } }
        .confirmationDialog("Delete this profile?", isPresented: deleteBinding, presenting: pendingDelete) { p in
            Button("Delete profile and key", role: .destructive) { delete(p) }
            Button("Cancel", role: .cancel) {}
        } message: { p in
            Text("This removes the profile for \(p.workspaceName) and permanently deletes this Mac's WireGuard private key for it from the Keychain. To connect again you will need a new invitation. Your administrator should also revoke the device.")
        }
    }

    private var deleteBinding: Binding<Bool> {
        Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })
    }

    private func delete(_ p: StoredProfile) {
        if vpn.isUp, vpn.status?.deviceId == p.profile?.device.id {
            error = "Disconnect before deleting the profile that is in use."
            return
        }
        do { try profiles.delete(p) } catch { self.error = Fmt.message(error) }
    }

    private func export(_ p: StoredProfile) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: ProfileStore.fileExtension) ?? .json]
        panel.nameFieldStringValue = "\(p.profile?.workspace.id ?? "profile").\(ProfileStore.fileExtension)"
        panel.message = "The exported profile contains no private key. It cannot connect from another computer without enrolling there."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try profiles.export(p, to: url) } catch { self.error = Fmt.message(error) }
    }

    private func chooseImport() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: ProfileStore.fileExtension) ?? .json, .json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { importing = try profiles.prepareImport(url) } catch { self.error = Fmt.message(error) }
    }
}

@MainActor
struct ProfileCard: View {
    let profile: StoredProfile
    let hasKey: Bool
    let isSelected: Bool
    let select: () -> Void
    let export: () -> Void
    let delete: () -> Void

    var body: some View {
        let p = profile.profile
        Panel(title: profile.workspaceName, systemImage: isSelected ? "checkmark.circle.fill" : "person.crop.rectangle",
              trailing: AnyView(badges)) {
            if let problem = profile.problem {
                Note(title: "Not verified — this profile cannot be used", detail: problem,
                     systemImage: "xmark.seal", color: HCG.err)
            }
            Field(label: "Workspace", value: p.map { "\($0.workspace.displayName) (\($0.workspace.id))" })
            Field(label: "Device", value: p.map { "\($0.device.name) (\($0.device.id))" })
            Field(label: "Device key fingerprint", value: fingerprint, unavailable: "Invalid key", mono: true)
            Field(label: "Device public key", value: p?.device.publicKey, mono: true)
            Field(label: "Addresses", value: p?.interface.addresses.joined(separator: ", "), mono: true)
            Field(label: "Gateway", value: p?.gateway.endpoint, mono: true)
            Field(label: "Management server", value: p?.management.api, mono: true)
            Field(label: "Signing key ID", value: Hex.grouped(String(profile.signed.keyId.prefix(32))) + " …", mono: true)
            Field(label: "Issued", value: Fmt.date(p?.issuedAt))
            HStack(spacing: 10) {
                if !isSelected && profile.isVerified { Button("Use for connection", action: select) }
                Button { export() } label: { Label("Export…", systemImage: "square.and.arrow.up") }
                if let pk = p?.device.publicKey { CopyButton(title: "Copy public key") { pk } }
                Spacer()
                Button(role: .destructive) { delete() } label: { Label("Delete…", systemImage: "trash") }
            }
            .padding(.top, 4)
        }
    }

    private var fingerprint: String? {
        guard let s = profile.profile?.device.publicKey, let k = try? WireGuardPublicKey(base64: s) else { return nil }
        return Hex.grouped(k.fingerprint)
    }

    private var badges: some View {
        HStack(spacing: 6) {
            if profile.isVerified {
                Badge(text: "SIGNATURE VERIFIED", color: HCG.ok)
            } else {
                Badge(text: "UNVERIFIED", color: HCG.err)
            }
            if hasKey {
                Badge(text: "KEY IN KEYCHAIN", color: HCG.cyan)
            } else {
                Badge(text: "NO KEY ON THIS MAC", color: HCG.warn)
            }
        }
    }
}

// MARK: - join

@MainActor
struct JoinSheet: View {
    @Binding var isPresented: Bool
    @EnvironmentObject private var profiles: ProfilesModel
    @State private var text = ""
    @State private var invitation: Invitation?
    @State private var deviceName = DeviceIdentity.defaultName()
    @State private var error: String?
    @State private var working = false
    @State private var result: EnrollmentResult?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Join a workspace").font(.title2.weight(.semibold))
            if let result {
                done(result)
            } else if let invitation {
                confirm(invitation)
            } else {
                paste
            }
            if let error { ErrorLine(message: error) }
        }
        .padding(24)
        .frame(width: 620)
        .background(HCG.obsidianRaised)
    }

    private var paste: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Paste the invitation your administrator sent you. It starts with hcgvpn1:, works once and expires quickly.")
                .foregroundColor(HCG.textDim)
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $text)
                .font(HCG.monoSmall)
                .frame(height: 110)
                .scrollContentBackground(.hidden)
                .background(HCG.obsidian)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(HCG.edgeStrong))
                .accessibilityLabel("Invitation")
            HStack {
                Button("Cancel") { isPresented = false }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Continue") { parse() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
    }

    private func confirm(_ inv: Invitation) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Check these details with your administrator before joining. The connection to the server is trusted only if its TLS key matches this fingerprint.")
                .foregroundColor(HCG.textDim)
                .fixedSize(horizontal: false, vertical: true)
            Panel(title: "Invitation", systemImage: "envelope.open") {
                Field(label: "Workspace", value: "\(inv.workspaceDisplayName) (\(inv.ws))")
                Field(label: "Management server", value: inv.api, mono: true)
                Field(label: "TLS fingerprint", value: Hex.grouped(inv.fp), mono: true)
                Field(label: "Expires", value: Fmt.relative(inv.exp))
            }
            HStack {
                Text("Device name").foregroundColor(HCG.textDim)
                TextField("Device name", text: $deviceName).textFieldStyle(.roundedBorder)
            }
            Text("Joining creates a new WireGuard key on this Mac and stores it in your Keychain. Only its public key is sent to the server.")
                .font(.callout)
                .foregroundColor(HCG.textDim)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Back") { invitation = nil; error = nil }.disabled(working)
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Join workspace") { join(inv) }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(working || deviceName.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
    }

    private func done(_ r: EnrollmentResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Note(title: "Joined \(r.verified.profile.workspace.displayName)",
                 detail: "The profile's signature was verified and its signing key pinned for this workspace. You can connect from the Connection section.",
                 systemImage: "checkmark.seal.fill", color: HCG.ok)
            Panel(title: "This device", systemImage: "laptopcomputer") {
                Field(label: "Device ID", value: r.device.id, mono: true)
                Field(label: "Address", value: r.device.address, mono: true)
                Field(label: "Public key", value: r.devicePublicKey.base64, mono: true)
                Field(label: "Key fingerprint", value: Hex.grouped(r.devicePublicKey.fingerprint), mono: true)
            }
            HStack {
                Spacer()
                Button("Done") { isPresented = false }.keyboardShortcut(.defaultAction)
            }
        }
    }

    private func parse() {
        do {
            invitation = try Invitation.parse(text)
            error = nil
        } catch {
            self.error = Fmt.message(error)
        }
    }

    private func join(_ inv: Invitation) {
        working = true
        error = nil
        let name = deviceName.trimmingCharacters(in: .whitespaces)
        Task {
            defer { working = false }
            do {
                result = try await profiles.join(inv, deviceName: name)
                text = ""
            } catch let e as ManagementAPIError {
                error = e.enrollmentExplanation
            } catch {
                self.error = Fmt.message(error)
            }
        }
    }
}

// MARK: - import

@MainActor
struct ImportSheet: View {
    let candidate: ImportCandidate
    let dismiss: () -> Void
    @EnvironmentObject private var profiles: ProfilesModel
    @State private var keyText = ""
    @State private var confirmed = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import profile").font(.title2.weight(.semibold))
            if candidate.needsKeyConfirmation {
                Note(title: "This profile is signed by a key this Mac does not trust yet",
                     detail: "The details below are UNVERIFIED. To import it, paste the workspace's signing public key from your administrator and confirm its fingerprint matches the one they gave you.",
                     systemImage: "exclamationmark.shield", color: HCG.warn)
            } else {
                Note(title: "Signature verified",
                     detail: "The profile verifies against a signing key already pinned for its workspace.",
                     systemImage: "checkmark.seal.fill", color: HCG.ok)
            }
            Panel(title: candidate.needsKeyConfirmation ? "Contents (unverified)" : "Contents", systemImage: "doc.text") {
                Field(label: "Workspace", value: candidate.preview.map { "\($0.workspace.displayName) (\($0.workspace.id))" })
                Field(label: "Device", value: candidate.preview.map { "\($0.device.name) (\($0.device.id))" })
                Field(label: "Tunnel routes", value: candidate.preview?.routes.allowedIPs.joined(separator: ", "), mono: true)
                Field(label: "Signed by key ID", value: candidate.keyIdGrouped, mono: true)
            }
            if candidate.needsKeyConfirmation { keyEntry }
            if let error { ErrorLine(message: error) }
            HStack {
                Button("Cancel", action: dismiss).keyboardShortcut(.cancelAction)
                Spacer()
                Button("Import") { complete() }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(candidate.needsKeyConfirmation && !(confirmed && keyMatches))
            }
        }
        .padding(24)
        .frame(width: 640)
        .background(HCG.obsidianRaised)
    }

    private var enteredKey: SigningKey? { try? SigningKey(base64: keyText) }
    private var keyMatches: Bool { enteredKey?.keyId == candidate.keyId }

    private var keyEntry: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("Signing public key (base64)", text: $keyText).textFieldStyle(.roundedBorder).font(HCG.monoSmall)
            if let k = enteredKey {
                Field(label: "Key ID of pasted key", value: Hex.grouped(k.keyId), mono: true)
                Label(keyMatches ? "Matches the key that signed this file." : "Does NOT match the key that signed this file.",
                      systemImage: keyMatches ? "checkmark.circle.fill" : "xmark.circle.fill")
                    .foregroundColor(keyMatches ? HCG.ok : HCG.err)
            } else if !keyText.isEmpty {
                Text("Not a 32-byte Ed25519 public key in base64.").foregroundColor(HCG.err).font(.callout)
            }
            Toggle("I confirmed this key ID with my administrator through a separate channel", isOn: $confirmed)
        }
    }

    private func complete() {
        do {
            try profiles.completeImport(candidate, confirmedKey: candidate.needsKeyConfirmation ? enteredKey : nil)
            dismiss()
        } catch {
            self.error = Fmt.message(error)
        }
    }
}

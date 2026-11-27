import HCGVPNKit
import SwiftUI

@MainActor
struct DiagnosticsSection: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        SectionPage(title: "Diagnostics",
                    subtitle: "The helper checks the profile signature, tunnel, handshake, routes, split DNS and the management server. Nothing here contains traffic, DNS queries or keys.") {
            HStack(spacing: 12) {
                Button {
                    Task { await vpn.diagnose() }
                } label: {
                    Label("Run diagnostics", systemImage: "stethoscope")
                }
                .buttonStyle(.borderedProminent)
                .disabled(vpn.diagnosing)
                if vpn.diagnosing { ProgressView().controlSize(.small) }
                Spacer()
                if let r = vpn.report {
                    CopyButton(title: "Copy redacted report") { r.redactedText(status: vpn.status) }
                }
            }
            if let e = vpn.diagnoseError { ErrorLine(message: e) { vpn.diagnoseError = nil } }
            HelperAvailabilityPanel()
            if let r = vpn.report {
                checks(r)
                Panel(title: "Report (redacted)", systemImage: "doc.plaintext") {
                    Text(r.redactedText(status: vpn.status))
                        .font(HCG.monoSmall)
                        .foregroundColor(HCG.text)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("Keys, tokens and invitation codes are masked. Addresses and fingerprints are kept because they are needed to diagnose problems.")
                        .font(.caption)
                        .foregroundColor(HCG.textFaint)
                }
            } else if !vpn.diagnosing {
                Panel(title: "No report yet", systemImage: "doc.text.magnifyingglass") {
                    Note(title: "Run diagnostics to check this Mac's connection",
                         detail: "Results are pass, warn, fail or skip. A skipped check could not run (for example, no profile is connected).")
                }
            }
        }
    }

    private func checks(_ r: DiagnosticsReport) -> some View {
        Panel(title: "Checks", systemImage: "checklist",
              trailing: AnyView(Text(Fmt.date(r.generatedAt) ?? "").font(.caption).foregroundColor(HCG.textFaint))) {
            ForEach(r.checks) { c in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: CheckStyle.icon(c.result))
                        .foregroundColor(CheckStyle.color(c.result))
                        .frame(width: 18)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(c.title.isEmpty ? c.id : c.title).foregroundColor(HCG.text)
                            Badge(text: c.result.rawValue.uppercased(), color: CheckStyle.color(c.result))
                        }
                        if !c.detail.isEmpty {
                            Text(c.detail).font(.callout).foregroundColor(HCG.textDim).textSelection(.enabled)
                        }
                        Text(c.id).font(HCG.monoSmall).foregroundColor(HCG.textFaint)
                    }
                    Spacer()
                }
                .padding(.vertical, 4)
                .accessibilityElement(children: .combine)
            }
        }
    }
}

import AppKit
import HCGVPNKit
import SwiftUI

/// HCG command palette (shared with HCG Server): obsidian surfaces, brushed
/// metal edges and a restrained cyan accent. Status colours are never the only
/// signal; every state also has a word and an icon.
enum HCG {
    static let obsidian = Color(red: 0.031, green: 0.039, blue: 0.051)
    static let obsidianRaised = Color(red: 0.063, green: 0.075, blue: 0.094)
    static let obsidianHigh = Color(red: 0.094, green: 0.110, blue: 0.133)
    static let edge = Color.white.opacity(0.09)
    static let edgeStrong = Color.white.opacity(0.16)
    static let cyan = Color(red: 0.36, green: 0.84, blue: 0.91)
    static let cyanDim = Color(red: 0.36, green: 0.84, blue: 0.91).opacity(0.16)
    static let text = Color(white: 0.93)
    static let textDim = Color(white: 0.62)
    static let textFaint = Color(white: 0.45)
    static let ok = Color(red: 0.36, green: 0.80, blue: 0.56)
    static let warn = Color(red: 0.92, green: 0.72, blue: 0.30)
    static let err = Color(red: 0.95, green: 0.45, blue: 0.45)

    static let metal = LinearGradient(
        colors: [Color(white: 0.30), Color(white: 0.17), Color(white: 0.24), Color(white: 0.14)],
        startPoint: .topLeading, endPoint: .bottomTrailing)

    static let mono = Font.system(.body, design: .monospaced)
    static let monoSmall = Font.system(.caption, design: .monospaced)
}

/// Fine horizontal grain that reads as brushed metal at low opacity.
@MainActor
struct BrushedMetal: View {
    var opacity: Double = 1

    var body: some View {
        Canvas { ctx, size in
            var seed: UInt64 = 0x9E37_79B9_7F4A_7C15
            var y: CGFloat = 0
            while y < size.height {
                seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                let a = Double((seed >> 33) % 1000) / 1000.0
                ctx.fill(Path(CGRect(x: 0, y: y, width: size.width, height: 1)),
                         with: .color(.white.opacity((0.008 + a * 0.03) * opacity)))
                y += 2
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// A titled obsidian panel with a brushed-metal header line.
@MainActor
struct Panel<Content: View>: View {
    let title: String
    let systemImage: String
    var trailing: AnyView? = nil
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .foregroundColor(HCG.cyan)
                    .accessibilityHidden(true)
                Text(title.uppercased())
                    .font(.system(size: 11, weight: .semibold))
                    .tracking(1.2)
                    .foregroundColor(HCG.textDim)
                Spacer()
                if let trailing { trailing }
            }
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)
            content()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background(
            ZStack {
                HCG.obsidianRaised
                BrushedMetal(opacity: 0.6)
                LinearGradient(colors: [Color.white.opacity(0.035), .clear], startPoint: .top, endPoint: .center)
            }
        )
        .overlay(alignment: .top) {
            Rectangle().fill(HCG.metal).frame(height: 1).opacity(0.8)
        }
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(HCG.edge, lineWidth: 1))
    }
}

/// A label and value row. A `nil` value is shown as unavailable.
@MainActor
struct Field: View {
    let label: String
    let value: String?
    var unavailable: String = "Unavailable"
    var mono = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .foregroundColor(HCG.textDim)
                .frame(width: 150, alignment: .leading)
            if let value, !value.isEmpty {
                Text(value)
                    .font(mono ? HCG.monoSmall : .callout)
                    .foregroundColor(HCG.text)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(unavailable).italic().foregroundColor(HCG.textFaint)
            }
            Spacer(minLength: 0)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }
}

/// A short, honest "no data" or problem message.
@MainActor
struct Note: View {
    let title: String
    let detail: String
    var systemImage = "info.circle"
    var color: Color = HCG.textFaint

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: systemImage)
                .font(.title3)
                .foregroundColor(color)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).foregroundColor(HCG.text)
                Text(detail)
                    .font(.callout)
                    .foregroundColor(HCG.textDim)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}

/// A small capsule label.
@MainActor
struct Badge: View {
    let text: String
    var color: Color = HCG.cyan

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .tracking(0.6)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .foregroundColor(color)
            .background(Capsule().fill(color.opacity(0.13)))
            .overlay(Capsule().stroke(color.opacity(0.35), lineWidth: 1))
    }
}

/// A red error line that can be dismissed.
@MainActor
struct ErrorLine: View {
    let message: String
    var dismiss: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundColor(HCG.err).accessibilityHidden(true)
            Text(message)
                .font(.callout)
                .foregroundColor(HCG.text)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            if let dismiss {
                Button(action: dismiss) { Image(systemName: "xmark") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Dismiss")
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 8).fill(HCG.err.opacity(0.12)))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(HCG.err.opacity(0.35), lineWidth: 1))
    }
}

/// Copies a string to the pasteboard; the label changes briefly to confirm.
@MainActor
struct CopyButton: View {
    let title: String
    let value: () -> String
    @State private var copied = false

    var body: some View {
        Button {
            Pasteboard.copy(value())
            copied = true
            Task {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                copied = false
            }
        } label: {
            Label(copied ? "Copied" : title, systemImage: copied ? "checkmark" : "doc.on.doc")
        }
    }
}

enum Pasteboard {
    static func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}

/// A section's scrolling page with a header line.
@MainActor
struct SectionPage<Content: View>: View {
    let title: String
    let subtitle: String
    @ViewBuilder var content: () -> Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.system(size: 22, weight: .semibold)).foregroundColor(HCG.text)
                    Text(subtitle).font(.callout).foregroundColor(HCG.textDim)
                }
                content()
            }
            .padding(24)
            .frame(maxWidth: 920, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(HCG.obsidian)
    }
}

// MARK: - status words, colours and icons

enum StateStyle {
    static func title(_ s: TunnelState) -> String {
        switch s {
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting…"
        case .connected: return "Connected"
        case .degraded: return "Degraded"
        case .error: return "Error"
        case .unknown: return "Unknown"
        }
    }

    static func detail(_ s: TunnelState) -> String {
        switch s {
        case .disconnected: return "No tunnel is up. Nothing is routed through HCG VPN."
        case .connecting: return "The tunnel interface is up; waiting for the first handshake with the gateway."
        case .connected: return "Handshake with the gateway within the last 180 seconds."
        case .degraded: return "The tunnel interface is up but the last handshake is older than 180 seconds."
        case .error: return "The helper reported an error."
        case .unknown: return "The helper reported a state this app does not know."
        }
    }

    static func color(_ s: TunnelState) -> Color {
        switch s {
        case .connected: return HCG.ok
        case .connecting: return HCG.cyan
        case .degraded: return HCG.warn
        case .error: return HCG.err
        case .disconnected, .unknown: return HCG.textFaint
        }
    }

    static func icon(_ s: TunnelState) -> String {
        switch s {
        case .connected: return "lock.shield.fill"
        case .connecting: return "circle.dotted"
        case .degraded: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        case .disconnected, .unknown: return "shield.slash"
        }
    }
}

enum CheckStyle {
    static func color(_ r: CheckResult) -> Color {
        switch r {
        case .pass: return HCG.ok
        case .warn: return HCG.warn
        case .fail: return HCG.err
        case .skip, .unknown: return HCG.textFaint
        }
    }

    static func icon(_ r: CheckResult) -> String {
        switch r {
        case .pass: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.circle.fill"
        case .skip: return "minus.circle"
        case .unknown: return "questionmark.circle"
        }
    }
}

enum Fmt {
    static let dateTime: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .medium
        return f
    }()

    static func date(_ d: Date?) -> String? { d.map { dateTime.string(from: $0) } }

    static func relative(_ d: Date?) -> String? {
        guard let d else { return nil }
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .full
        return "\(f.localizedString(for: d, relativeTo: Date())) (\(dateTime.string(from: d)))"
    }

    static func bytes(_ n: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .binary)
    }

    static func message(_ error: Error) -> String {
        if let l = error as? LocalizedError, let d = l.errorDescription { return d }
        return error.localizedDescription
    }
}

import SwiftUI
import UIKit

enum Glass {
    static let ink = Color(red: 0.04, green: 0.05, blue: 0.09)
    static let primaryText = Color.white
    static let secondaryText = Color.white.opacity(0.64)
    static let accent = LinearGradient(
        colors: [
            Color(red: 0.62, green: 0.78, blue: 1.0),
            Color(red: 0.55, green: 0.48, blue: 0.98),
        ],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )
}

struct AmbientBackground: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30.0, paused: reduceMotion)) { timeline in
            let time = reduceMotion ? 0 : timeline.date.timeIntervalSinceReferenceDate
            ZStack {
                Glass.ink
                blob(Color(red: 0.34, green: 0.52, blue: 1.0), x: -150 + sin(time / 7) * 28, y: -280, size: 360)
                blob(Color(red: 0.28, green: 0.82, blue: 0.90), x: 170 + cos(time / 8) * 18, y: -30, size: 300)
                blob(Color(red: 0.58, green: 0.40, blue: 0.96), x: 30, y: 340 + sin(time / 9) * 16, size: 340)
                blob(Color(red: 0.96, green: 0.46, blue: 0.70), x: -120, y: 160, size: 240)
            }
        }
        .ignoresSafeArea()
    }

    private func blob(_ color: Color, x: CGFloat, y: CGFloat, size: CGFloat) -> some View {
        Circle()
            .fill(color.opacity(0.55))
            .frame(width: size, height: size)
            .blur(radius: 80)
            .offset(x: x, y: y)
    }
}

struct GlassCard<Content: View>: View {
    var padding: CGFloat = 18
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 28, style: .continuous))
            .overlay(highlight)
            .shadow(color: .black.opacity(0.28), radius: 24, y: 14)
    }

    private var highlight: some View {
        RoundedRectangle(cornerRadius: 28, style: .continuous)
            .stroke(
                LinearGradient(
                    colors: [
                        Color.white.opacity(0.72),
                        Color.white.opacity(0.08),
                        Color.white.opacity(0.28),
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                lineWidth: 1
            )
            .overlay(alignment: .top) {
                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color.white.opacity(0.22), Color.white.opacity(0)],
                            startPoint: .top,
                            endPoint: .center
                        )
                    )
                    .padding(1)
                    .allowsHitTesting(false)
            }
    }
}

struct GlassField: View {
    var title: String
    var systemImage: String
    @Binding var text: String
    var secure = false
    var keyboard: UIKeyboardType = .default
    var textContent: UITextContentType? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.footnote.weight(.medium))
                .foregroundStyle(Glass.secondaryText)
            HStack(spacing: 10) {
                Image(systemName: systemImage)
                    .foregroundStyle(Glass.secondaryText)
                    .frame(width: 20)
                field
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(keyboard)
                    .textContentType(textContent)
                    .foregroundStyle(Glass.primaryText)
            }
            .padding(.horizontal, 14)
            .frame(height: 52)
            .background(.thinMaterial, in: Capsule())
            .overlay(Capsule().stroke(Color.white.opacity(0.28), lineWidth: 1))
        }
    }

    @ViewBuilder private var field: some View {
        if secure {
            SecureField("", text: $text)
        } else {
            TextField("", text: $text)
        }
    }
}

struct GlassButton: View {
    var title: String
    var systemImage: String
    var enabled = true
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                Text(title)
                    .font(.body.weight(.semibold))
            }
            .frame(maxWidth: .infinity)
            .frame(height: 54)
            .foregroundStyle(.white)
            .background {
                Capsule().fill(Glass.accent)
                Capsule().fill(.ultraThinMaterial)
                Capsule().stroke(Color.white.opacity(0.45), lineWidth: 1)
            }
        }
        .buttonStyle(.plain)
        .opacity(enabled ? 1 : 0.42)
        .disabled(!enabled)
    }
}

struct SecondaryGlassButton: View {
    var title: String
    var systemImage: String
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .font(.subheadline.weight(.semibold))
                .frame(maxWidth: .infinity)
                .frame(height: 46)
                .foregroundStyle(.white)
                .background(.thinMaterial, in: Capsule())
                .overlay(Capsule().stroke(Color.white.opacity(0.32), lineWidth: 1))
        }
        .buttonStyle(.plain)
    }
}

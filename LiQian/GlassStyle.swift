import SwiftUI
import UIKit

enum Glass {
    static let ink = Color.black
    static let primaryText = Color.white
    static let secondaryText = Color.white.opacity(0.62)
    static let line = Color.white.opacity(0.28)
    static let accent = LinearGradient(
        colors: [Color.white, Color.white.opacity(0.86)],
        startPoint: .top,
        endPoint: .bottom
    )
}

struct AmbientBackground: View {
    var body: some View {
        Color.black
            .ignoresSafeArea()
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
            .overlay(
                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .stroke(Glass.line, lineWidth: 1)
            )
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
            .background(Color.white.opacity(0.06), in: Capsule())
            .overlay(Capsule().stroke(Glass.line, lineWidth: 1))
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
            .foregroundStyle(.black)
            .background(Color.white, in: Capsule())
        }
        .buttonStyle(.plain)
        .opacity(enabled ? 1 : 0.38)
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
                .background(Color.white.opacity(0.06), in: Capsule())
                .overlay(Capsule().stroke(Glass.line, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }
}

enum Keyboard {
    static func dismiss() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}

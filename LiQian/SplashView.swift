import SwiftUI

struct SplashView: View {
    var onFinished: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var appeared = false
    @State private var didFinish = false

    var body: some View {
        ZStack {
            AmbientBackground()
            VStack(spacing: 22) {
                seal
                VStack(spacing: 8) {
                    Text("璃签")
                        .font(.system(size: 42, weight: .semibold, design: .rounded))
                        .foregroundStyle(.white)
                    Text("用你自己的 Apple ID 签名")
                        .font(.subheadline)
                        .foregroundStyle(Glass.secondaryText)
                }
                .opacity(appeared ? 1 : 0)
                .offset(y: appeared ? 0 : 10)
            }
            VStack {
                Spacer()
                Text("轻触跳过")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(Color.white.opacity(0.55))
                    .padding(.bottom, 36)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture(perform: finish)
        .onAppear {
            withAnimation(reduceMotion ? .easeOut(duration: 0.2) : .spring(response: 0.7, dampingFraction: 0.78)) {
                appeared = true
            }
        }
        .task {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            finish()
        }
    }

    private var seal: some View {
        ZStack {
            Circle()
                .fill(.ultraThinMaterial)
                .frame(width: 148, height: 148)
                .overlay(
                    Circle().stroke(
                        AngularGradient(
                            colors: [.white.opacity(0.9), .white.opacity(0.05), .cyan.opacity(0.8), .white.opacity(0.9)],
                            center: .center
                        ),
                        lineWidth: 1.4
                    )
                )
                .shadow(color: Color(red: 0.45, green: 0.62, blue: 1).opacity(0.35), radius: 30)
            Circle()
                .trim(from: 0, to: appeared ? 1 : 0.05)
                .stroke(Glass.accent, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .frame(width: 168, height: 168)
                .rotationEffect(.degrees(appeared ? 360 : 0))
                .animation(reduceMotion ? nil : .easeInOut(duration: 1.6), value: appeared)
            Text("签")
                .font(.system(size: 62, weight: .medium, design: .serif))
                .foregroundStyle(.white)
        }
        .scaleEffect(appeared ? 1 : 0.86)
        .opacity(appeared ? 1 : 0)
    }

    private func finish() {
        guard !didFinish else { return }
        didFinish = true
        onFinished()
    }
}

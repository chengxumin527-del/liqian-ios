import SwiftUI

struct SplashView: View {
    var onFinished: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var appeared = false
    @State private var didFinish = false

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 22) {
                ZStack {
                    Circle()
                        .fill(.ultraThinMaterial)
                        .frame(width: 148, height: 148)
                        .overlay(Circle().stroke(Color.white.opacity(0.7), lineWidth: 1))
                    Circle()
                        .trim(from: 0, to: appeared ? 1 : 0.05)
                        .stroke(Color.white, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                        .frame(width: 168, height: 168)
                        .rotationEffect(.degrees(appeared ? 360 : 0))
                        .animation(reduceMotion ? nil : .easeInOut(duration: 1.6), value: appeared)
                    Text("签")
                        .font(.system(size: 62, weight: .medium, design: .serif))
                        .foregroundStyle(.white)
                }
                .scaleEffect(appeared ? 1 : 0.86)
                .opacity(appeared ? 1 : 0)
                Text("璃签")
                    .font(.system(size: 42, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
                    .opacity(appeared ? 1 : 0)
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

    private func finish() {
        guard !didFinish else { return }
        didFinish = true
        onFinished()
    }
}

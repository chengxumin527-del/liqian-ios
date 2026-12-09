import SwiftUI
import UIKit

struct RootView: View {
    @StateObject private var model = SigningModel()
    @State private var showSplash = true
    @State private var tab = 0

    var body: some View {
        NavigationStack {
            ZStack {
                AmbientBackground()
                if showSplash {
                    SplashView {
                        withAnimation(.easeInOut(duration: 0.45)) {
                            showSplash = false
                        }
                    }
                    .transition(.opacity)
                } else {
                    shell
                        .transition(.opacity)
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("完成") { Keyboard.dismiss() }
                        .foregroundStyle(.white)
                }
            }
        }
        .preferredColorScheme(.dark)
        .onAppear { model.load() }
    }

    private var shell: some View {
        ZStack(alignment: .bottom) {
            Group {
                if tab == 0 {
                    SigningView(model: model)
                } else {
                    SettingsView(model: model)
                }
            }
            HStack(spacing: 8) {
                tabButton("签名", "signature", 0)
                tabButton("设置", "gearshape", 1)
            }
            .padding(6)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().stroke(Color.white.opacity(0.35), lineWidth: 1))
            .padding(.horizontal, 48)
            .padding(.bottom, 18)
            .shadow(color: .black.opacity(0.25), radius: 16, y: 8)
        }
    }

    private func tabButton(_ title: String, _ symbol: String, _ index: Int) -> some View {
        Button {
            tab = index
        } label: {
            Label(title, systemImage: symbol)
                .font(.subheadline.weight(.semibold))
                .frame(maxWidth: .infinity)
                .frame(height: 42)
                .foregroundStyle(tab == index ? Color.black : Color.white)
                .background(tab == index ? AnyShapeStyle(Color.white) : AnyShapeStyle(Color.clear), in: Capsule())
        }
        .buttonStyle(.plain)
    }
}

@main
struct LiQianApp: App {
    var body: some Scene {
        WindowGroup {
            RootView()
        }
    }
}

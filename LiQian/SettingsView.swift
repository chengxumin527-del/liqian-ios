import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @ObservedObject var model: SigningModel
    @State private var importing = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("设置")
                    .font(.system(size: 40, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
                    .padding(.top, 8)
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(model.pairingSummary)
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        GlassField(title: "地址", systemImage: "network", text: $model.tunnelHost)
                        GlassField(title: "lockdown", systemImage: "number", text: $model.lockdownPort, keyboard: .numberPad)
                        GlassField(title: "usbmux", systemImage: "number", text: $model.usbmuxPort, keyboard: .numberPad)
                        SecondaryGlassButton(title: "检测", systemImage: "antenna.radiowaves.left.and.right") {
                            Keyboard.dismiss()
                            model.probeTunnel()
                        }
                        SecondaryGlassButton(title: "导入配对文件", systemImage: "doc.badge.plus") {
                            importing = true
                        }
                        if model.canSelfPair {
                            SecondaryGlassButton(title: "本机配对", systemImage: "iphone.and.arrow.forward") {
                                model.selfPair()
                            }
                        }
                        if !model.tunnelDetail.isEmpty, model.tunnelDetail != "还没有检测通道" {
                            Text(model.tunnelDetail)
                                .font(.footnote)
                                .foregroundStyle(.white)
                                .lineLimit(3)
                        }
                        Button("删除配对记录") { model.deletePairing() }
                            .font(.footnote)
                            .foregroundStyle(.white)
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Button("删除密码") { model.deletePassword() }
                        Button("删除证书") { model.deleteCertificate() }
                    }
                    .font(.footnote)
                    .foregroundStyle(.white)
                }
                if !model.errorText.isEmpty {
                    Text(model.errorText)
                        .font(.footnote)
                        .foregroundStyle(.white)
                        .lineLimit(4)
                }
            }
            .padding(20)
            .padding(.bottom, 140)
        }
        .scrollDismissesKeyboard(.interactively)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                model.importPairing(url)
            }
        }
    }
}

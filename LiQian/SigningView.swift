import SwiftUI
import UniformTypeIdentifiers

struct SigningView: View {
    @ObservedObject var model: SigningModel
    @State private var importing = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("璃签")
                    .font(.system(size: 40, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
                    .padding(.top, 8)
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Label(model.ipaName.isEmpty ? "IPA" : model.ipaName, systemImage: "doc.zipper")
                            .font(.headline)
                            .foregroundStyle(.white)
                        if !model.bundleID.isEmpty {
                            Text(model.bundleID)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Glass.secondaryText)
                        }
                        SecondaryGlassButton(title: "导入 IPA", systemImage: "square.and.arrow.down") {
                            importing = true
                        }
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 14) {
                        Text("Apple ID")
                            .font(.headline)
                            .foregroundStyle(.white)
                        GlassField(title: "账号", systemImage: "person", text: $model.appleID, keyboard: .emailAddress, textContent: .username)
                        GlassField(title: "密码", systemImage: "lock", text: $model.password, secure: true, textContent: .password)
                        Toggle("记住密码", isOn: $model.rememberPassword)
                            .font(.footnote)
                            .tint(.white)
                            .foregroundStyle(.white)
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        GlassField(title: "UDID", systemImage: "iphone", text: $model.udid)
                        SecondaryGlassButton(title: "读取 UDID", systemImage: "dot.radiowaves.left.and.right") {
                            Keyboard.dismiss()
                            model.readUDIDFromTunnel()
                        }
                    }
                }
                if model.needsCode {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            GlassField(title: "验证码", systemImage: "number", text: $model.code, keyboard: .numberPad)
                            SecondaryGlassButton(title: "短信验证码", systemImage: "message") {
                                model.sendSMS()
                            }
                            GlassButton(title: "提交", systemImage: "checkmark", enabled: !model.working) {
                                Keyboard.dismiss()
                                model.submitCode()
                            }
                        }
                    }
                }
                GlassButton(
                    title: model.working ? "处理中" : "签名",
                    systemImage: "signature",
                    enabled: !model.working && !model.needsCode && !model.ipaName.isEmpty && !model.encrypted
                ) {
                    Keyboard.dismiss()
                    model.sign()
                }
                if !model.steps.isEmpty {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            ForEach(model.steps) { step in
                                HStack(spacing: 10) {
                                    Image(systemName: symbol(step.state))
                                        .foregroundStyle(.white.opacity(step.state == "waiting" ? 0.35 : 1))
                                        .frame(width: 18)
                                    Text(step.title)
                                        .foregroundStyle(.white)
                                    Spacer()
                                }
                                .font(.subheadline)
                            }
                        }
                    }
                }
                if let url = model.signedURL {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            ShareLink(item: url) {
                                Label("导出", systemImage: "square.and.arrow.up")
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 46)
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(.white)
                            .background(Color.white.opacity(0.06), in: Capsule())
                            .overlay(Capsule().stroke(Glass.line, lineWidth: 1))
                            SecondaryGlassButton(title: "安装", systemImage: "arrow.down.circle") {
                                model.installSigned()
                            }
                        }
                    }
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
                model.importIPA(url)
            }
        }
    }

    private func symbol(_ state: String) -> String {
        switch state {
        case "done": return "checkmark.circle.fill"
        case "active": return "circle.dotted"
        case "failed": return "xmark.circle.fill"
        default: return "circle"
        }
    }
}

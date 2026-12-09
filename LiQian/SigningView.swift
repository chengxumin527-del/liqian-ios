import SwiftUI
import UniformTypeIdentifiers

struct SigningView: View {
    @ObservedObject var model: SigningModel
    @State private var importing = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Label(model.ipaName.isEmpty ? "还没有 IPA" : model.ipaName, systemImage: "doc.zipper")
                            .font(.headline)
                            .foregroundStyle(.white)
                        if !model.bundleID.isEmpty {
                            Text(model.bundleID)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Glass.secondaryText)
                        }
                        Text(model.encrypted ? "这个包仍被 App Store 加密，不能签名。" : "签名使用你自己的个人开发证书，不使用共享或企业证书。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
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
                        Toggle("把密码留在本机钥匙串", isOn: $model.rememberPassword)
                            .font(.footnote)
                            .tint(.white)
                            .foregroundStyle(Glass.secondaryText)
                        Text("密码只发给 Apple，不写日志，也不经过别的服务器。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("设备 UDID")
                            .font(.headline)
                            .foregroundStyle(.white)
                        GlassField(title: "UDID", systemImage: "iphone", text: $model.udid)
                        Text("iOS 不让应用直接读取 UDID。可以从本机配对通道读取，也可以从电脑粘贴。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        SecondaryGlassButton(title: "从本机通道读取", systemImage: "dot.radiowaves.left.and.right") {
                            model.readUDIDFromTunnel()
                        }
                    }
                }
                if model.needsCode {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("双重认证")
                                .font(.headline)
                                .foregroundStyle(.white)
                            Text(model.codeHint)
                                .font(.footnote)
                                .foregroundStyle(Glass.secondaryText)
                            GlassField(title: "验证码", systemImage: "number", text: $model.code, keyboard: .numberPad)
                            SecondaryGlassButton(title: "发送短信验证码", systemImage: "message") {
                                model.sendSMS()
                            }
                            GlassButton(title: "提交验证码", systemImage: "checkmark", enabled: !model.working) {
                                model.submitCode()
                            }
                        }
                    }
                }
                GlassButton(
                    title: model.working ? "正在处理" : "签名",
                    systemImage: "signature",
                    enabled: !model.working && !model.needsCode && !model.ipaName.isEmpty && !model.encrypted
                ) {
                    model.sign()
                }
                if !model.steps.isEmpty {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("进度")
                                .font(.headline)
                                .foregroundStyle(.white)
                            ForEach(model.steps) { step in
                                HStack(spacing: 10) {
                                    Image(systemName: symbol(step.state))
                                        .foregroundStyle(color(step.state))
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
                            Text("签名完成")
                                .font(.headline)
                                .foregroundStyle(.white)
                            Text("可以通过系统分享表导出已签名的 IPA。安装要另走本机配对通道，不是电脑那种 USB 安装。")
                                .font(.footnote)
                                .foregroundStyle(Glass.secondaryText)
                            ShareLink(item: url) {
                                Label("导出已签名 IPA", systemImage: "square.and.arrow.up")
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 46)
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(.white)
                            .background(.thinMaterial, in: Capsule())
                            .overlay(Capsule().stroke(Color.white.opacity(0.32), lineWidth: 1))
                            SecondaryGlassButton(title: "通过本机通道安装", systemImage: "arrow.down.circle") {
                                model.installSigned()
                            }
                        }
                    }
                }
                if !model.warnings.isEmpty {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("需要知道")
                                .font(.headline)
                                .foregroundStyle(.white)
                            ForEach(model.warnings, id: \.self) { warning in
                                Text(warning)
                                    .font(.footnote)
                                    .foregroundStyle(Glass.secondaryText)
                            }
                        }
                    }
                }
                if !model.errorText.isEmpty {
                    Text(model.errorText)
                        .font(.footnote)
                        .foregroundStyle(Color(red: 1, green: 0.75, blue: 0.75))
                        .padding(.horizontal, 4)
                }
                if !model.lines.isEmpty {
                    Text(model.lines.joined(separator: "\n"))
                        .font(.caption.monospaced())
                        .foregroundStyle(Glass.secondaryText)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(20)
            .padding(.bottom, 88)
        }
        .scrollDismissesKeyboard(.interactively)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                model.importIPA(url)
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("璃签")
                .font(.system(size: 40, weight: .semibold, design: .rounded))
                .foregroundStyle(.white)
            Text(model.status)
                .font(.subheadline)
                .foregroundStyle(Glass.secondaryText)
        }
        .padding(.top, 8)
    }

    private func symbol(_ state: String) -> String {
        switch state {
        case "done": return "checkmark.circle.fill"
        case "active": return "circle.dotted"
        case "failed": return "xmark.circle.fill"
        default: return "circle"
        }
    }

    private func color(_ state: String) -> Color {
        switch state {
        case "done": return Color(red: 0.55, green: 0.9, blue: 0.75)
        case "failed": return Color(red: 1, green: 0.6, blue: 0.62)
        case "active": return .white
        default: return Color.white.opacity(0.35)
        }
    }
}

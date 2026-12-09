import SwiftUI
import UniformTypeIdentifiers
import LiQianCore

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
                    VStack(alignment: .leading, spacing: 10) {
                        Text("这台手机")
                            .font(.headline)
                            .foregroundStyle(.white)
                        Text(model.systemSummary)
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("安装前要打开")
                            .font(.headline)
                            .foregroundStyle(.white)
                        ForEach(InstallPathPolicy.requirements, id: \.self) { item in
                            Label(item, systemImage: "checkmark.circle")
                                .font(.footnote)
                                .foregroundStyle(Glass.secondaryText)
                        }
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("本机配对通道")
                            .font(.headline)
                            .foregroundStyle(.white)
                        Text(model.pairingSummary)
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        Text(model.tunnelDetail)
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        GlassField(title: "LocalDevVPN 地址", systemImage: "network", text: $model.tunnelHost)
                        GlassField(title: "lockdown 端口", systemImage: "number", text: $model.lockdownPort, keyboard: .numberPad)
                        GlassField(title: "usbmux 端口", systemImage: "number", text: $model.usbmuxPort, keyboard: .numberPad)
                        SecondaryGlassButton(title: "检测通道", systemImage: "antenna.radiowaves.left.and.right") {
                            model.probeTunnel()
                        }
                        SecondaryGlassButton(title: "导入电脑上的配对文件", systemImage: "doc.badge.plus") {
                            importing = true
                        }
                        if model.canSelfPair {
                            SecondaryGlassButton(title: "本机自己配对", systemImage: "iphone.and.arrow.forward") {
                                model.selfPair()
                            }
                        } else {
                            Text("这个系统版本不能由手机给自己配对，请导入电脑生成的配对文件。")
                                .font(.footnote)
                                .foregroundStyle(Glass.secondaryText)
                        }
                        Button("删除配对记录") { model.deletePairing() }
                            .font(.footnote)
                            .foregroundStyle(Color.white.opacity(0.8))
                    }
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("钥匙串")
                            .font(.headline)
                            .foregroundStyle(.white)
                        Text("密码如果保存，只存在这台手机的钥匙串，不会同步到 iCloud。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        Button("删除已保存的 Apple ID 密码") { model.deletePassword() }
                        Button("删除本机开发证书和私钥") { model.deleteCertificate() }
                    }
                    .font(.footnote)
                    .foregroundStyle(.white)
                }
                GlassCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("能做和不能做")
                            .font(.headline)
                            .foregroundStyle(.white)
                        Text("能做：用你的 Apple ID 申请个人开发证书，在手机上签名，再通过分享表导出 IPA。iOS 27 可以尝试本机配对；更早的系统导入配对文件后，走 LocalDevVPN 的 lockdown 通道调用系统安装服务。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        Text("不能做：没有配对通道时，不能像电脑插 USB 那样把 IPA 装进这台手机。不会关闭 Apple 的签名校验，也不会使用共享、泄露或企业证书。iOS 17 到 26 的 RemoteXPC 隧道还没有做完，安装失败时会说明原因。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                        Text("签名格式沿用 zsign 的 Mach-O CMS 思路，本仓库是独立的 Swift 实现，许可证是 MIT。没有复制 SideStore 的 AGPL 代码。")
                            .font(.footnote)
                            .foregroundStyle(Glass.secondaryText)
                    }
                }
                if !model.errorText.isEmpty {
                    Text(model.errorText)
                        .font(.footnote)
                        .foregroundStyle(Color(red: 1, green: 0.75, blue: 0.75))
                }
            }
            .padding(20)
            .padding(.bottom, 88)
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                model.importPairing(url)
            }
        }
    }
}

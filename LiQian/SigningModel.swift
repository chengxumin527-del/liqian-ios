import Foundation
import LiQianCore

struct SignStep: Identifiable, Equatable {
    var id: String
    var title: String
    var state: String
}

@MainActor
final class SigningModel: ObservableObject {
    @Published var appleID = ""
    @Published var password = ""
    @Published var rememberPassword = false
    @Published var code = ""
    @Published var needsCode = false
    @Published var codeHint = ""
    @Published var udid = ""
    @Published var ipaName = ""
    @Published var bundleID = ""
    @Published var displayName = ""
    @Published var encrypted = false
    @Published var working = false
    @Published var status = "导入 IPA，用你自己的 Apple ID 签名"
    @Published var lines: [String] = []
    @Published var steps: [SignStep] = []
    @Published var signedURL: URL?
    @Published var warnings: [String] = []
    @Published var tunnelHost = TunnelDefaults.host
    @Published var lockdownPort = "\(TunnelDefaults.lockdownPort)"
    @Published var usbmuxPort = "\(TunnelDefaults.usbmuxPort)"
    @Published var tunnelDetail = "还没有检测通道"
    @Published var pairingSummary = "还没有配对记录"
    @Published var errorText = ""

    private var ipaData: Data?
    private var signedData: Data?
    private let client = AppleIDClient()
    private let installer = DeviceInstaller()
    private var loggedIn = false
    private let defaults = UserDefaults.standard

    var systemSummary: String {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return InstallPathPolicy.summary(major: version.majorVersion, minor: version.minorVersion, patch: version.patchVersion)
    }

    var canSelfPair: Bool {
        InstallPathPolicy.mode(forMajorVersion: ProcessInfo.processInfo.operatingSystemVersion.majorVersion) == .selfPair
    }

    func load() {
        if let saved = defaults.string(forKey: "liqian.appleID"), !saved.isEmpty {
            appleID = saved
            if let secret = KeychainVault.loadPassword(account: saved) {
                secret.reveal { password = $0 }
                rememberPassword = true
            }
        }
        if let host = defaults.string(forKey: "liqian.tunnelHost"), !host.isEmpty { tunnelHost = host }
        if let port = defaults.string(forKey: "liqian.lockdownPort"), !port.isEmpty { lockdownPort = port }
        if let mux = defaults.string(forKey: "liqian.usbmuxPort"), !mux.isEmpty { usbmuxPort = mux }
        if let savedUDID = defaults.string(forKey: "liqian.udid") { udid = savedUDID }
        adoptPairingDroppedInDocuments()
        refreshPairingSummary()
    }

    func importIPA(_ url: URL) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let metadata = try IPASigner.read(data)
            ipaData = data
            ipaName = url.lastPathComponent
            bundleID = metadata.bundleIdentifier
            displayName = metadata.displayName
            encrypted = metadata.encrypted
            signedURL = nil
            signedData = nil
            warnings = []
            errorText = ""
            status = encrypted ? "这个 IPA 仍是加密包，不能签名" : "已读取 \(metadata.displayName.isEmpty ? metadata.bundleIdentifier : metadata.displayName)"
            note("已导入 \(url.lastPathComponent)")
        } catch {
            errorText = liqianMessage(error)
        }
    }

    func sign() {
        Task { await runSign() }
    }

    func submitCode() {
        Task { await runCode() }
    }

    func sendSMS() {
        Task {
            do {
                try await client.sendSMS()
                note("已请求短信验证码")
            } catch {
                errorText = liqianMessage(error)
            }
        }
    }

    func exportReady() -> URL? { signedURL }

    func installSigned() {
        Task { await runInstall() }
    }

    func probeTunnel() {
        saveTunnel()
        guard let ports = ports() else { return }
        Task.detached { [installer, host = tunnelHost, lockdown = ports.lockdown, mux = ports.usbmux] in
            installer.probe(host: host, lockdownPort: lockdown, usbmuxPort: mux)
        }.valueMap { [weak self] status in
            Task { @MainActor in
                self?.tunnelDetail = status.detail
            }
        }
    }

    func readUDIDFromTunnel() {
        saveTunnel()
        guard let record = loadPairing(), let ports = ports() else {
            errorText = canSelfPair ? "还没有配对记录。可以先在设置里尝试本机配对。" : systemSummary
            return
        }
        Task {
            working = true
            defer { working = false }
            do {
                let value = try await Task.detached { [installer, host = tunnelHost, ports, record] in
                    try installer.readUDID(host: host, lockdownPort: ports.lockdown, usbmuxPort: ports.usbmux, record: record)
                }.value
                udid = value
                defaults.set(value, forKey: "liqian.udid")
                note("已从本机通道读到 UDID")
            } catch {
                errorText = liqianMessage(error)
            }
        }
    }

    func selfPair() {
        guard canSelfPair else {
            errorText = systemSummary
            return
        }
        saveTunnel()
        guard let ports = ports() else { return }
        Task {
            working = true
            defer { working = false }
            do {
                let record = try await Task.detached { [installer, host = tunnelHost, ports] in
                    try installer.selfPair(host: host, lockdownPort: ports.lockdown, usbmuxPort: ports.usbmux)
                }.value
                try store(record)
                note("本机配对记录已保存在这台手机上")
            } catch {
                errorText = liqianMessage(error)
            }
        }
    }

    func importPairing(_ url: URL) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let record = try PairingRecord.parse(data)
            try store(record)
            adoptUDID(fromFileName: url.lastPathComponent)
            note("已导入配对文件")
        } catch {
            errorText = liqianMessage(error)
        }
    }

    func deletePassword() {
        KeychainVault.deletePassword(account: appleID)
        password = ""
        rememberPassword = false
        note("已从钥匙串删除 Apple ID 密码")
    }

    func deleteCertificate() {
        let team = defaults.string(forKey: "liqian.teamID") ?? ""
        if !team.isEmpty {
            KeychainVault.deleteCertificate(teamID: team)
            KeychainVault.deleteKey(teamID: team)
        }
        note("已删除本机保存的开发证书和私钥")
    }

    func deletePairing() {
        try? FileManager.default.removeItem(at: pairingFile)
        pairingSummary = "还没有配对记录"
        note("已删除本机配对记录")
    }

    private func runSign() async {
        guard let ipaData else {
            errorText = "请先导入 IPA。"
            return
        }
        guard !encrypted else {
            errorText = LiQianError.encryptedBinary.localizedDescription
            return
        }
        working = true
        errorText = ""
        warnings = []
        signedURL = nil
        prepareSteps()
        defer { working = false }
        do {
            defaults.set(appleID, forKey: "liqian.appleID")
            let secret = SecretString(password)
            if !loggedIn {
                mark("login", "active")
                let step = try await client.signIn(appleID: appleID, password: secret)
                if rememberPassword {
                    try KeychainVault.savePassword(secret, account: appleID)
                } else {
                    KeychainVault.deletePassword(account: appleID)
                    password = ""
                }
                switch step {
                case .ready:
                    loggedIn = true
                    mark("login", "done")
                    note("Apple ID 已登录")
                case .needsCode(let hint):
                    needsCode = true
                    codeHint = hint
                    mark("code", "active")
                    status = "等待双重认证"
                    note(hint)
                    return
                }
            }
            try await finishSigning(ipaData)
        } catch {
            errorText = liqianMessage(error)
            failActive()
        }
    }

    private func runCode() async {
        guard let ipaData else { return }
        working = true
        defer { working = false }
        do {
            try await client.submit(code: SecretString(code))
            code = ""
            needsCode = false
            loggedIn = true
            mark("code", "done")
            mark("login", "done")
            note("双重认证已通过")
            try await finishSigning(ipaData)
        } catch {
            errorText = liqianMessage(error)
            mark("code", "failed")
        }
    }

    private func finishSigning(_ ipaData: Data) async throws {
        if udid.trimmingCharacters(in: .whitespacesAndNewlines).count < 20 {
            adoptPairingDroppedInDocuments()
        }
        if udid.trimmingCharacters(in: .whitespacesAndNewlines).count < 20, let record = loadPairing(), let ports = ports() {
            mark("udid", "active")
            do {
                udid = try await Task.detached { [installer, host = tunnelHost, ports, record] in
                    try installer.readUDID(host: host, lockdownPort: ports.lockdown, usbmuxPort: ports.usbmux, record: record)
                }.value
                defaults.set(udid, forKey: "liqian.udid")
            } catch {
                // The pairing plist does not contain the UDID. A failed tunnel must not hide that the file itself was read.
                note("配对文件已读取，但本机通道没有返回 UDID。")
            }
        }
        mark("udid", udid.count >= 20 ? "done" : "failed")
        mark("certificate", "active")
        status = "正在向 Apple 申请个人开发证书"
        let prepared = try await client.prepare(
            bundleID: bundleID,
            displayName: displayName.isEmpty ? bundleID : displayName,
            udid: udid,
            deviceName: "璃签本机"
        )
        defaults.set(prepared.material.teamID, forKey: "liqian.teamID")
        mark("certificate", "done")
        note(prepared.reusedCertificate ? "使用这台手机上已有的开发证书" : "已申请新的个人开发证书")
        note("团队：\(prepared.teamName)")
        if CertificateChain.intermediates(for: prepared.material.leafCertificate, in: prepared.material.intermediates).isEmpty {
            warnings.append("签名里可能缺少 WWDR 中间证书。如果系统拒绝安装，先看证书链。")
        }
        mark("sign", "active")
        status = "正在签名"
        let signed = try IPASigner.sign(ipaData, material: prepared.material, key: prepared.signer)
        warnings.append(contentsOf: signed.warnings)
        let url = try writeSigned(signed.data, name: ipaName)
        signedData = signed.data
        signedURL = url
        mark("sign", "done")
        status = "签名完成，可以导出"
        note("cdhash \(signed.cdhashHex)")
    }

    private func runInstall() async {
        guard let signedData, let record = loadPairing(), let ports = ports() else {
            errorText = loadPairing() == nil ? systemSummary : "还没有签好的 IPA。"
            return
        }
        saveTunnel()
        working = true
        defer { working = false }
        mark("install", "active")
        do {
            try await Task.detached { [installer, signedData, bundleID, host = tunnelHost, ports, record] in
                try installer.install(
                    ipa: signedData,
                    bundleIdentifier: bundleID,
                    host: host,
                    lockdownPort: ports.lockdown,
                    usbmuxPort: ports.usbmux,
                    record: record
                ) { _, _ in }
            }.value
            mark("install", "done")
            status = "系统安装服务已返回完成"
            note("安装请求已完成。如果桌面没有图标，以系统提示为准。")
        } catch {
            mark("install", "failed")
            errorText = liqianMessage(error)
        }
    }

    private func prepareSteps() {
        steps = [
            SignStep(id: "login", title: "登录 Apple ID", state: "waiting"),
            SignStep(id: "code", title: "双重认证", state: "waiting"),
            SignStep(id: "udid", title: "确认本机 UDID", state: "waiting"),
            SignStep(id: "certificate", title: "申请开发证书和描述文件", state: "waiting"),
            SignStep(id: "sign", title: "签名", state: "waiting"),
            SignStep(id: "install", title: "本机安装", state: "waiting"),
        ]
    }

    private func mark(_ id: String, _ state: String) {
        guard let index = steps.firstIndex(where: { $0.id == id }) else { return }
        steps[index].state = state
    }

    private func failActive() {
        if let index = steps.firstIndex(where: { $0.state == "active" }) {
            steps[index].state = "failed"
        }
    }

    private func note(_ text: String) {
        lines.append(LogRedactor.redact(text))
        if lines.count > 8 { lines.removeFirst(lines.count - 8) }
    }

    private func ports() -> (lockdown: Int, usbmux: Int)? {
        guard TunnelAddress.isAllowed(tunnelHost), let lockdown = Int(lockdownPort), let mux = Int(usbmuxPort) else {
            errorText = "通道地址或端口不正确。"
            return nil
        }
        return (lockdown, mux)
    }

    private func saveTunnel() {
        defaults.set(tunnelHost, forKey: "liqian.tunnelHost")
        defaults.set(lockdownPort, forKey: "liqian.lockdownPort")
        defaults.set(usbmuxPort, forKey: "liqian.usbmuxPort")
    }

    private var pairingFile: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("pairing.plist")
    }

    private func store(_ record: PairingRecord) throws {
        try record.plist().write(to: pairingFile, options: .completeFileProtection)
        refreshPairingSummary()
    }

    private func loadPairing() -> PairingRecord? {
        if let data = try? Data(contentsOf: pairingFile), let record = try? PairingRecord.parse(data) {
            return record
        }
        return adoptPairingDroppedInDocuments()
    }

    /// USB copies keep the computer filename, which is the UDID. They are not renamed to pairing.plist.
    @discardableResult
    private func adoptPairingDroppedInDocuments() -> PairingRecord? {
        let folder = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        guard let files = try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) else { return nil }
        let plists = files.filter { $0.pathExtension.lowercased() == "plist" }
            .sorted { lhs, rhs in
                if lhs.lastPathComponent == "pairing.plist" { return true }
                if rhs.lastPathComponent == "pairing.plist" { return false }
                return lhs.lastPathComponent < rhs.lastPathComponent
            }
        var adopted: PairingRecord?
        for url in plists {
            guard let data = try? Data(contentsOf: url), let record = try? PairingRecord.parse(data) else { continue }
            if adopted == nil {
                if url.lastPathComponent != "pairing.plist" {
                    try? record.plist().write(to: pairingFile, options: .completeFileProtection)
                }
                adopted = record
            }
            adoptUDID(fromFileName: url.lastPathComponent)
        }
        return adopted
    }

    private func adoptUDID(fromFileName filename: String) {
        guard udid.trimmingCharacters(in: .whitespacesAndNewlines).count < 20 else { return }
        guard let found = PairingFileHint.udid(fromFileName: filename) else { return }
        udid = found
        defaults.set(found, forKey: "liqian.udid")
    }

    private func refreshPairingSummary() {
        if let record = loadPairing() {
            pairingSummary = "已保存配对记录，Host \(record.hostID.prefix(8))…"
        } else {
            pairingSummary = "还没有配对记录"
        }
    }

    private func writeSigned(_ data: Data, name: String) throws -> URL {
        let folder = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("Signed", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let base = name.replacingOccurrences(of: ".ipa", with: "")
        let url = folder.appendingPathComponent("\(base)-signed.ipa")
        try data.write(to: url, options: .atomic)
        return url
    }
}

private extension Task where Failure == Never {
    func valueMap(_ body: @escaping (Success) -> Void) {
        Task<Void, Never> {
            body(await value)
        }
    }
}

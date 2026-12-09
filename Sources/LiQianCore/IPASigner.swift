import Foundation

public struct IPAMetadata: Equatable {
    public var bundleIdentifier: String
    public var displayName: String
    public var executable: String
    public var encrypted: Bool
}

public struct SignMaterial {
    public var teamID: String
    public var leafCertificate: Data
    public var intermediates: [Data]
    public var provisioningProfile: Data
    public var signingTime: Date

    public init(
        teamID: String,
        leafCertificate: Data,
        intermediates: [Data],
        provisioningProfile: Data,
        signingTime: Date = Date()
    ) {
        self.teamID = teamID
        self.leafCertificate = leafCertificate
        self.intermediates = intermediates
        self.provisioningProfile = provisioningProfile
        self.signingTime = signingTime
    }
}

public struct SignedIPA {
    public var data: Data
    public var bundleIdentifier: String
    public var cdhashHex: String
    public var warnings: [String]
}

public enum IPASigner {
    public static func read(_ ipa: Data) throws -> IPAMetadata {
        let entries = try dictionary(ZipArchive.extract(ipa))
        let root = try mainAppRoot(entries)
        let info = try infoDictionary(entries, root: root)
        let executable = info["CFBundleExecutable"] as? String ?? ""
        guard !executable.isEmpty else {
            throw LiQianError.invalidIPA("Info.plist 里没有 CFBundleExecutable")
        }
        let binary = entries[root + "/" + executable] ?? Data()
        return IPAMetadata(
            bundleIdentifier: info["CFBundleIdentifier"] as? String ?? "",
            displayName: (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? "",
            executable: executable,
            encrypted: MachOSigner.isEncrypted(binary)
        )
    }

    public static func sign(_ ipa: Data, material: SignMaterial, key: RSAKeySigning) throws -> SignedIPA {
        var entries = try dictionary(ZipArchive.extract(ipa))
        let root = try mainAppRoot(entries)
        let profile = try ProvisioningProfile.parse(material.provisioningProfile)
        if profile.provisionsAllDevices {
            throw LiQianError.enterpriseNotAllowed
        }
        if profile.teamID.isEmpty || material.teamID != profile.teamID {
            throw LiQianError.profile("描述文件的团队是 \(profile.teamID)，和当前登录的团队 \(material.teamID) 不一致。")
        }
        var warnings: [String] = []
        let cdhash = try signBundle(
            root: root,
            entries: &entries,
            material: material,
            profile: profile,
            key: key,
            isTopLevelApp: true,
            warnings: &warnings
        )
        let bundleID = try bundleIdentifier(entries, root: root)
        let archived = try ZipArchive.archive(entries.keys.sorted().compactMap { path in
            guard !path.hasPrefix("__MACOSX/") else { return nil }
            return ZipEntry(path: path, data: entries[path] ?? Data())
        })
        return SignedIPA(
            data: archived,
            bundleIdentifier: bundleID,
            cdhashHex: Digests.hex(cdhash),
            warnings: warnings
        )
    }

    private static func signBundle(
        root: String,
        entries: inout [String: Data],
        material: SignMaterial,
        profile: ProvisioningProfile,
        key: RSAKeySigning,
        isTopLevelApp: Bool,
        warnings: inout [String]
    ) throws -> Data {
        var info = try infoDictionary(entries, root: root)
        var bundleID = info["CFBundleIdentifier"] as? String ?? ""
        if isTopLevelApp, let required = profile.explicitBundleIdentifier(), required != bundleID {
            warnings.append("描述文件绑定的包名是 \(required)，已把主程序包名从 \(bundleID) 改成它。")
            bundleID = required
            info["CFBundleIdentifier"] = required
            entries[root + "/Info.plist"] = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        }
        guard let executable = info["CFBundleExecutable"] as? String, !executable.isEmpty else {
            throw LiQianError.invalidIPA("\(root) 缺少可执行文件名")
        }
        let executablePath = root + "/" + executable
        guard let binary = entries[executablePath] else {
            throw LiQianError.invalidIPA("找不到可执行文件 \(executablePath)")
        }
        if MachOSigner.isEncrypted(binary) {
            throw LiQianError.encryptedBinary
        }
        if isTopLevelApp {
            let oldKeys = Set(MachOSigner.entitlementKeys(binary))
            let newKeys = Set(profile.entitlements.keys)
            let ignored: Set<String> = ["application-identifier", "com.apple.developer.team-identifier"]
            let missing = oldKeys.subtracting(newKeys).subtracting(ignored).sorted()
            if !missing.isEmpty {
                warnings.append("原签名里的这些权限不在个人开发描述文件中，签名时不会保留，系统可能因此拒绝安装：\(missing.joined(separator: "、"))")
            }
        } else if !profile.covers(bundleIdentifier: bundleID) {
            warnings.append("描述文件没有覆盖 \(bundleID)。扩展或嵌套包可能无法安装。")
        }

        var nested: [String: Data] = [:]
        for child in childBundles(root: root, entries: entries).sorted(by: { $0.count > $1.count }) {
            let hash = try signBundle(
                root: child,
                entries: &entries,
                material: material,
                profile: profile,
                key: key,
                isTopLevelApp: false,
                warnings: &warnings
            )
            nested[String(child.dropFirst(root.count + 1))] = hash
        }
        for path in entries.keys.sorted() where path.hasPrefix(root + "/") && isBareMachO(path, root: root, entries: entries) {
            let relative = String(path.dropFirst(root.count + 1))
            if relative == executable || nested[relative] != nil { continue }
            if childBundles(root: root, entries: entries).contains(where: { path.hasPrefix($0 + "/") }) { continue }
            let signed = try MachOSigner.sign(
                entries[path] ?? Data(),
                request: MachOSignRequest(
                    identifier: URL(fileURLWithPath: path).lastPathComponent,
                    teamID: material.teamID,
                    infoPlist: nil,
                    codeResources: nil,
                    entitlements: [:],
                    leafCertificate: material.leafCertificate,
                    intermediates: material.intermediates,
                    mainExecutable: false,
                    signingTime: material.signingTime
                ),
                key: key
            )
            entries[path] = signed.data
            nested[relative] = signed.cdhash
        }

        let embedProfile = root.hasSuffix(".app") || root.hasSuffix(".appex")
        if embedProfile {
            entries[root + "/embedded.mobileprovision"] = material.provisioningProfile
        }
        let resources = codeResources(root: root, entries: entries, executable: executable, nested: nested)
        entries[root + "/_CodeSignature/CodeResources"] = resources
        let infoData = entries[root + "/Info.plist"] ?? Data()
        let entitlements = signingEntitlements(profile: profile, teamID: material.teamID, bundleID: bundleID, main: root.hasSuffix(".app") || root.hasSuffix(".appex"))
        let signed = try MachOSigner.sign(
            entries[executablePath] ?? Data(),
            request: MachOSignRequest(
                identifier: bundleID,
                teamID: material.teamID,
                infoPlist: infoData,
                codeResources: resources,
                entitlements: entitlements,
                leafCertificate: material.leafCertificate,
                intermediates: material.intermediates,
                mainExecutable: true,
                signingTime: material.signingTime
            ),
            key: key
        )
        entries[executablePath] = signed.data
        guard let inspection = MachOSigner.inspect(signed.data), inspection.codePagesMatch else {
            throw LiQianError.crypto("签名写完后自检没有通过，已放弃这个包。")
        }
        return signed.cdhash
    }

    private static func signingEntitlements(profile: ProvisioningProfile, teamID: String, bundleID: String, main: Bool) -> [String: Any] {
        guard main else { return [:] }
        var entitlements = profile.entitlements
        entitlements["application-identifier"] = "\(teamID).\(bundleID)"
        entitlements["com.apple.developer.team-identifier"] = teamID
        return entitlements
    }

    private static func dictionary(_ entries: [ZipEntry]) throws -> [String: Data] {
        var output: [String: Data] = [:]
        for entry in entries {
            if output[entry.path] != nil {
                throw LiQianError.invalidIPA("IPA 里有重复路径 \(entry.path)")
            }
            output[entry.path] = entry.data
        }
        return output
    }

    private static func mainAppRoot(_ entries: [String: Data]) throws -> String {
        let matches = entries.keys.filter { path in
            guard path.hasPrefix("Payload/"), path.hasSuffix(".app/Info.plist") else { return false }
            return path.split(separator: "/").count == 3
        }.sorted()
        guard let info = matches.first else {
            throw LiQianError.invalidIPA("IPA 里没有 Payload/*.app")
        }
        return String(info.dropLast("/Info.plist".count))
    }

    private static func infoDictionary(_ entries: [String: Data], root: String) throws -> [String: Any] {
        guard let data = entries[root + "/Info.plist"] else {
            throw LiQianError.invalidIPA("\(root) 缺少 Info.plist")
        }
        guard let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            throw LiQianError.invalidIPA("\(root) 的 Info.plist 无法读取")
        }
        return plist
    }

    private static func bundleIdentifier(_ entries: [String: Data], root: String) throws -> String {
        let info = try infoDictionary(entries, root: root)
        return info["CFBundleIdentifier"] as? String ?? ""
    }

    private static func childBundles(root: String, entries: [String: Data]) -> [String] {
        let markers: Set<String> = ["Frameworks", "PlugIns", "Plug-ins", "Extensions", "XPCServices", "Watch"]
        let suffixes = [".framework", ".appex", ".app", ".xctest"]
        var found = Set<String>()
        let prefix = root + "/"
        for path in entries.keys where path.hasPrefix(prefix) {
            let parts = path.dropFirst(prefix.count).split(separator: "/").map(String.init)
            guard parts.count >= 2, markers.contains(parts[0]) else { continue }
            if suffixes.contains(where: { parts[1].hasSuffix($0) }) {
                found.insert(prefix + parts[0] + "/" + parts[1])
            }
        }
        return Array(found)
    }

    private static func isBareMachO(_ path: String, root: String, entries: [String: Data]) -> Bool {
        guard let data = entries[path], data.count >= 4 else { return false }
        let little = data.u32LE(0)
        let big = data.u32BE(0)
        return little == 0xFEEDFACF || little == 0xFEEDFACE || big == 0xCAFEBABE
    }

    private static func codeResources(root: String, entries: [String: Data], executable: String, nested: [String: Data]) -> Data {
        let rules = fileRules(executable: executable)
        var files: [String: Any] = [:]
        var files2: [String: Any] = [:]
        var added = Set<String>()
        let prefix = root + "/"
        for path in entries.keys.sorted() where path.hasPrefix(prefix) {
            let relative = String(path.dropFirst(prefix.count))
            guard let rule = bestRule(rules, relative) else { continue }
            if rule.omit { continue }
            if rule.nested {
                let key = nestedBundleKey(relative) ?? relative
                if let cdhash = nested[key], !added.contains(key) {
                    added.insert(key)
                    files2[key] = [
                        "cdhash": cdhash,
                        "requirement": "anchor apple generic",
                    ]
                }
                continue
            }
            let bytes = entries[path] ?? Data()
            let sha1 = Digests.sha1(bytes)
            files[relative] = sha1
            files2[relative] = ["hash": sha1, "hash2": Digests.sha256(bytes)]
        }
        let plist: [String: Any] = [
            "files": files,
            "files2": files2,
            "rules": rulesPropertyList(rules),
            "rules2": rulesPropertyList(rules),
        ]
        return (try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)) ?? Data()
    }

    private struct FileRule {
        var pattern: String
        var omit: Bool
        var nested: Bool
        var weight: Double
    }

    private static func fileRules(executable: String) -> [FileRule] {
        let executablePattern = "^" + NSRegularExpression.escapedPattern(for: executable) + "$"
        return [
            FileRule(pattern: #"^_CodeSignature/"#, omit: true, nested: false, weight: 20000),
            FileRule(pattern: executablePattern, omit: true, nested: false, weight: 15000),
            FileRule(pattern: #"^Info\.plist$"#, omit: true, nested: false, weight: 20),
            FileRule(pattern: #"^PkgInfo$"#, omit: true, nested: false, weight: 20),
            FileRule(pattern: #"^\.DS_Store$"#, omit: true, nested: false, weight: 2000),
            FileRule(pattern: #"^.*\.lproj/locversion\.plist$"#, omit: true, nested: false, weight: 1100),
            FileRule(pattern: #"^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|Extensions|XPCServices|Watch)/"#, omit: false, nested: true, weight: 5000),
            FileRule(pattern: #"^Base\.lproj/"#, omit: false, nested: false, weight: 1010),
            FileRule(pattern: #"^.*\.lproj/"#, omit: false, nested: false, weight: 1000),
            FileRule(pattern: #"^embedded\.mobileprovision$"#, omit: false, nested: false, weight: 20),
            FileRule(pattern: #"^.*"#, omit: false, nested: false, weight: 1),
        ]
    }

    private static func bestRule(_ rules: [FileRule], _ relative: String) -> FileRule? {
        var winner: FileRule?
        for rule in rules where matches(rule.pattern, relative) {
            if winner == nil || rule.weight > winner!.weight {
                winner = rule
            }
        }
        return winner
    }

    private static func matches(_ pattern: String, _ text: String) -> Bool {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return false }
        let range = NSRange(text.startIndex..., in: text)
        return regex.firstMatch(in: text, options: [], range: range) != nil
    }

    private static func nestedBundleKey(_ relative: String) -> String? {
        let parts = relative.split(separator: "/").map(String.init)
        guard parts.count >= 2 else { return nil }
        let suffixes = [".framework", ".appex", ".app", ".xctest"]
        if suffixes.contains(where: { parts[1].hasSuffix($0) }) {
            return parts[0] + "/" + parts[1]
        }
        return nil
    }

    private static func rulesPropertyList(_ rules: [FileRule]) -> [String: Any] {
        var output: [String: Any] = [:]
        for rule in rules {
            if !rule.omit && !rule.nested && rule.weight == 1 {
                output[rule.pattern] = true
            } else {
                var body: [String: Any] = ["weight": rule.weight]
                if rule.omit { body["omit"] = true }
                if rule.nested { body["nested"] = true }
                output[rule.pattern] = body
            }
        }
        return output
    }
}

import Foundation

public struct ProvisioningProfile {
    public var name: String
    public var teamIDs: [String]
    public var applicationIdentifier: String
    public var devices: [String]
    public var entitlements: [String: Any]
    public var certificatesDER: [Data]
    public var provisionsAllDevices: Bool
    public var expiration: Date?

    public var teamID: String { teamIDs.first ?? "" }

    public static func parse(_ data: Data) throws -> ProvisioningProfile {
        guard let plistData = embeddedPlist(data),
              let root = try PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [String: Any]
        else {
            throw LiQianError.profile("无法读取描述文件。它应当是 Apple 签发的 mobileprovision。")
        }
        let entitlements = root["Entitlements"] as? [String: Any] ?? [:]
        let teams = stringList(root["TeamIdentifier"])
        let team = teams.first ?? prefixTeam(entitlements["application-identifier"] as? String)
        var normalized = entitlements
        if normalized["com.apple.developer.team-identifier"] == nil, !team.isEmpty {
            normalized["com.apple.developer.team-identifier"] = team
        }
        return ProvisioningProfile(
            name: root["Name"] as? String ?? "",
            teamIDs: teams.isEmpty && !team.isEmpty ? [team] : teams,
            applicationIdentifier: entitlements["application-identifier"] as? String ?? "",
            devices: stringList(root["ProvisionedDevices"]),
            entitlements: normalized,
            certificatesDER: dataList(root["DeveloperCertificates"]),
            provisionsAllDevices: root["ProvisionsAllDevices"] as? Bool ?? false,
            expiration: root["ExpirationDate"] as? Date
        )
    }

    public func covers(bundleIdentifier: String) -> Bool {
        let team = teamID
        let prefix = team + "."
        guard applicationIdentifier.hasPrefix(prefix) else { return false }
        let rest = String(applicationIdentifier.dropFirst(prefix.count))
        if rest == "*" { return true }
        if rest.hasSuffix(".*") {
            let base = String(rest.dropLast(2))
            return bundleIdentifier == base || bundleIdentifier.hasPrefix(base + ".")
        }
        return rest == bundleIdentifier
    }

    public func explicitBundleIdentifier() -> String? {
        let team = teamID
        let prefix = team + "."
        guard applicationIdentifier.hasPrefix(prefix) else { return nil }
        let rest = String(applicationIdentifier.dropFirst(prefix.count))
        if rest.isEmpty || rest.contains("*") { return nil }
        return rest
    }

    private static func embeddedPlist(_ data: Data) -> Data? {
        if (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) != nil {
            return data
        }
        let xmlStart = Data("<?xml".utf8)
        let plistStart = Data("<plist".utf8)
        let plistEnd = Data("</plist>".utf8)
        let start = data.range(of: xmlStart)?.lowerBound ?? data.range(of: plistStart)?.lowerBound
        if let start, let end = data.range(of: plistEnd, in: start..<data.endIndex) {
            return data[start..<end.upperBound]
        }
        if let binary = data.range(of: Data("bplist00".utf8)) {
            return data[binary.lowerBound...]
        }
        return nil
    }

    private static func stringList(_ value: Any?) -> [String] {
        if let list = value as? [String] { return list }
        if let list = value as? [Any] { return list.compactMap { $0 as? String } }
        return []
    }

    private static func dataList(_ value: Any?) -> [Data] {
        if let list = value as? [Data] { return list }
        if let list = value as? [Any] { return list.compactMap { $0 as? Data } }
        return []
    }

    private static func prefixTeam(_ identifier: String?) -> String {
        guard let identifier, let dot = identifier.firstIndex(of: ".") else { return "" }
        return String(identifier[..<dot])
    }
}

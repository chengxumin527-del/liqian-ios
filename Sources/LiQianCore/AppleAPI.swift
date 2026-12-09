import Foundation

public enum GrandSlamMessage {
    public static let endpoint = URL(string: "https://gsa.apple.com/grandslam/GsService2")!

    public static func envelope(cpd: [String: Any], parameters: [String: Any]) -> [String: Any] {
        var request = parameters
        request["cpd"] = cpd
        return [
            "Header": ["Version": "1.0.1"],
            "Request": request,
        ]
    }
}

public enum AppleResponseText {
    public static func message(status: Int, body: String, code: Int? = nil) -> String {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        let looksLikeHTML = lower.contains("<html") || lower.contains("<!doctype") || lower.contains("<head>") || lower.contains("<script")
        if looksLikeHTML || lower.contains("service temporarily unavailable") {
            if status == 503 || lower.contains("503") {
                return "Apple 返回了 503 网页，登录没有完成。请稍后再试。密码只发给 Apple。"
            }
            return "Apple 返回了网页而不是登录结果（HTTP \(status)）。"
        }
        if let code, code != 0 {
            if code == -22406 {
                return "Apple ID 或密码没有通过 GrandSlam 校验。"
            }
            let detail = trimmed.isEmpty ? "" : " \(String(trimmed.prefix(80)))"
            return "Apple 拒绝了登录（\(code)）。\(detail)"
        }
        if trimmed.isEmpty {
            return "登录没有完成（HTTP \(status)）。"
        }
        return String(trimmed.prefix(160))
    }
}

public enum AppleEndpoints {
    public static let idmsa = URL(string: "https://idmsa.apple.com")!
    public static let appStoreConnect = URL(string: "https://appstoreconnect.apple.com")!
    public static let developer = URL(string: "https://developer.apple.com")!
    public static let developerServices = URL(string: "https://developerservices2.apple.com")!
    public static let grandSlam = GrandSlamMessage.endpoint
    public static let protocolVersion = "QH65B2"
    public static let xcodeClientID = "XABBG36SBA"
    public static let hosts = [
        "idmsa.apple.com",
        "gsa.apple.com",
        "appstoreconnect.apple.com",
        "developer.apple.com",
        "developerservices2.apple.com",
    ]

    public static func requireApple(_ url: URL) throws {
        guard let host = url.host?.lowercased(), hosts.contains(host) else {
            throw LiQianError.apple("拒绝把 Apple ID 请求发到 \(url.host ?? "未知地址")。登录只访问 Apple 的服务器。")
        }
    }
}

public struct DeveloperTeam: Equatable {
    public var teamID: String
    public var name: String
    public var type: String
    public var isInHouse: Bool

    public init(teamID: String, name: String, type: String, isInHouse: Bool) {
        self.teamID = teamID
        self.name = name
        self.type = type
        self.isInHouse = isInHouse
    }
}

public enum DeveloperPortal {
    public static let iOSDevelopmentCertificateType = "5QPB9NHCEI"
    public static let developmentDistribution = "limited"

    public static func teams(parsing data: Data) throws -> [DeveloperTeam] {
        if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
           let found = teamRows(in: plist), !found.isEmpty {
            return found
        }
        return try teams(from: data)
    }

    public static func teams(from json: Data) throws -> [DeveloperTeam] {
        let object = try jsonObject(json)
        if let message = failureMessage(object) {
            throw LiQianError.apple(message)
        }
        let rows = array(object, keys: ["teams", "teamList"])
        return rows.map { row in
            let type = string(row, keys: ["type", "teamType"]) ?? ""
            let lowered = type.lowercased()
            let inHouse = lowered.contains("in-house") || lowered.contains("inhouse") || lowered.contains("enterprise")
            return DeveloperTeam(
                teamID: string(row, keys: ["teamId", "teamID"]) ?? "",
                name: string(row, keys: ["name", "teamName"]) ?? "",
                type: type,
                isInHouse: inHouse
            )
        }.filter { !$0.teamID.isEmpty }
    }

    public static func choosePersonal(_ teams: [DeveloperTeam]) throws -> DeveloperTeam {
        let usable = teams.filter { !$0.isInHouse && !$0.teamID.isEmpty }
        guard let team = usable.first(where: { $0.type.lowercased().contains("individual") || $0.type.lowercased().contains("free") }) ?? usable.first else {
            throw LiQianError.enterpriseNotAllowed
        }
        return team
    }

    public static func stringValue(_ json: Data, keys: [String]) -> String? {
        guard let object = try? jsonObject(json) else { return nil }
        return string(object, keys: keys)
    }

    public static func rows(_ json: Data, key: String) throws -> [[String: Any]] {
        let object = try jsonObject(json)
        if let message = failureMessage(object) {
            throw LiQianError.apple(message)
        }
        return array(object, keys: [key])
    }

    public static func form(_ fields: [String: String]) -> String {
        fields.keys.sorted().map { key in
            "\(escape(key))=\(escape(fields[key] ?? ""))"
        }.joined(separator: "&")
    }

    public static func sanitized(_ text: String, secrets: [SecretString]) -> String {
        var output = LogRedactor.redact(text)
        for secret in secrets {
            secret.reveal { value in
                guard value.count >= 4 else { return }
                output = output.replacingOccurrences(of: value, with: "•••")
            }
        }
        if output.count > 500 {
            output = String(output.prefix(500))
        }
        return output
    }

    private static func teamRows(in value: Any) -> [DeveloperTeam]? {
        if let dict = value as? [String: Any] {
            if let rows = dict["teams"] as? [[String: Any]] ?? dict["teamList"] as? [[String: Any]] {
                let teams = rows.compactMap { row -> DeveloperTeam? in
                    let id = string(row, keys: ["teamId", "teamID"]) ?? ""
                    guard !id.isEmpty else { return nil }
                    let type = string(row, keys: ["type", "teamType"]) ?? ""
                    let lowered = type.lowercased()
                    let inHouse = lowered.contains("in-house") || lowered.contains("inhouse") || lowered.contains("enterprise")
                    return DeveloperTeam(teamID: id, name: string(row, keys: ["name", "teamName"]) ?? "", type: type, isInHouse: inHouse)
                }
                return teams
            }
            for child in dict.values {
                if let found = teamRows(in: child), !found.isEmpty { return found }
            }
        } else if let list = value as? [Any] {
            for child in list {
                if let found = teamRows(in: child), !found.isEmpty { return found }
            }
        }
        return nil
    }

    private static func jsonObject(_ data: Data) throws -> [String: Any] {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw LiQianError.apple("Apple 返回的不是 JSON")
        }
        return object
    }

    private static func failureMessage(_ object: [String: Any]) -> String? {
        if let messages = object["validationMessages"] as? [[String: Any]] {
            let text = messages.compactMap { $0["validationUserMessage"] as? String }.joined(separator: " ")
            if !text.isEmpty { return "苹果返回：\(text)" }
        }
        if let code = object["resultCode"] as? Int, code != 0 {
            let text = string(object, keys: ["userString", "resultString", "errorMessage"]) ?? "错误码 \(code)"
            return "苹果返回：\(text)"
        }
        return nil
    }

    private static func array(_ object: [String: Any], keys: [String]) -> [[String: Any]] {
        for key in keys {
            if let rows = object[key] as? [[String: Any]] { return rows }
        }
        return []
    }

    private static func string(_ object: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let value = object[key] as? String, !value.isEmpty { return value }
        }
        return nil
    }

    private static func escape(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }
}

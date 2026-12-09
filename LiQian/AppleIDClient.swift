import Foundation
import UIKit
import LiQianCore

struct PreparedSigning {
    var material: SignMaterial
    var signer: SecRSASigner
    var teamName: String
    var reusedCertificate: Bool
}

enum LoginStep {
    case ready
    case needsCode(String)
}

final class AppleIDClient: @unchecked Sendable {
    private let redirect = RedirectStopper()
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration, delegate: redirect, delegateQueue: nil)
    }()

    private let grandSlam = GrandSlamClient()
    private var cookies: [String: String] = [:]
    private var widgetKey = ""
    private var sessionID = ""
    private var scnt = ""
    private var csrf: [String: String] = [:]
    private var phoneID: Int?

    func signIn(appleID: String, password: SecretString) async throws -> LoginStep {
        let step = try await grandSlam.signIn(username: appleID, password: password)
        if case .ready = step {
            cookies["myacinfo"] = grandSlam.developerToken
        }
        return step
    }

    func submit(code: SecretString) async throws {
        try await grandSlam.submit(code: code)
        cookies["myacinfo"] = grandSlam.developerToken
        guard cookies["myacinfo"]?.isEmpty == false else {
            throw LiQianError.apple("验证码之后没有拿到开发者会话。")
        }
    }

    func sendSMS() async throws {
        try await grandSlam.sendSMS()
    }

    func prepare(bundleID: String, displayName: String, udid: String, deviceName: String) async throws -> PreparedSigning {
        guard cookies["myacinfo"] != nil else {
            throw LiQianError.apple("还没有登录。")
        }
        let trimmedUDID = udid.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmedUDID.count >= 20 else {
            throw LiQianError.apple("还没有这台设备的 UDID。iOS 不允许应用直接读取它。请先用本机配对通道读取，或从电脑粘贴。没有 UDID 就做不出能装回这台手机的开发描述文件。")
        }
        let teams = try DeveloperPortal.teams(parsing: try await portal("account/listTeams.action").data)
        let team = try DeveloperPortal.choosePersonal(teams)
        let key = try KeychainVault.loadOrCreateKey(teamID: team.teamID)
        let signer = SecRSASigner(key: key)
        let reused = KeychainVault.loadCertificate(teamID: team.teamID) != nil
        let certificate: Data
        if let existing = KeychainVault.loadCertificate(teamID: team.teamID) {
            certificate = existing
        } else {
            let pem = try CertificationRequestBuilder.pem(commonName: "LiQian", key: signer)
            let created = try await portal("account/ios/certificate/submitCertificateRequest.action", fields: [
                "teamId": team.teamID,
                "type": DeveloperPortal.iOSDevelopmentCertificateType,
                "csrContent": pem,
            ])
            guard let certificateID = DeveloperPortal.stringValue(created.data, keys: ["certificateId"]) ?? nestedString(created.data, keys: ["certificateId"]) else {
                throw LiQianError.apple(created.message ?? "Apple 没有返回新的开发证书。如果这个团队已经有一张证书而私钥不在这台手机上，请到 developer.apple.com 撤销那张 iOS Development 证书后再试。璃签不会自动撤销。")
            }
            certificate = try await download(
                "account/ios/certificate/downloadCertificateContent.action",
                query: [
                    "teamId": team.teamID,
                    "certificateId": certificateID,
                    "type": DeveloperPortal.iOSDevelopmentCertificateType,
                ]
            )
            try KeychainVault.saveCertificate(certificate, teamID: team.teamID)
        }

        let devices = try await portal("account/ios/device/listDevices.action", fields: [
            "teamId": team.teamID,
            "pageNumber": "1",
            "pageSize": "200",
            "includeRemovedDevices": "false",
        ])
        var deviceID = match(devices.data, listKey: "devices", idKey: "deviceId", valueKey: "deviceNumber", equals: trimmedUDID)
        if deviceID == nil {
            let added = try await portal("account/ios/device/addDevices.action", fields: [
                "teamId": team.teamID,
                "deviceClasses": deviceClass(),
                "deviceNumbers": trimmedUDID,
                "deviceNames": deviceName,
                "register": "single",
            ])
            deviceID = match(added.data, listKey: "devices", idKey: "deviceId", valueKey: "deviceNumber", equals: trimmedUDID)
                ?? nestedString(added.data, keys: ["deviceId"])
        }
        guard let deviceID else {
            throw LiQianError.apple("这台设备没有注册到你的个人团队。")
        }

        let identifiers = try await portal("account/ios/identifiers/listAppIds.action", fields: [
            "teamId": team.teamID,
            "pageNumber": "1",
            "pageSize": "200",
        ])
        var appID = match(identifiers.data, listKey: "appIds", idKey: "appIdId", valueKey: "identifier", equals: bundleID)
        if appID == nil {
            let created = try await portal("account/ios/identifiers/addAppId.action", fields: [
                "teamId": team.teamID,
                "name": portalName(displayName, fallback: "LiQian"),
                "type": "explicit",
                "identifier": bundleID,
            ])
            appID = nestedString(created.data, keys: ["appIdId"])
        }
        guard let appID else {
            throw LiQianError.apple("没有为 \(bundleID) 建好 App ID。免费个人团队的 App ID 数量有限。")
        }

        guard let certificateID = nestedString(try await portal("account/ios/certificate/listCertRequests.action", fields: [
            "teamId": team.teamID,
            "types": DeveloperPortal.iOSDevelopmentCertificateType,
            "pageNumber": "1",
            "pageSize": "20",
        ]).data, keys: ["certificateId"]) else {
            throw LiQianError.apple("Apple 没有返回开发证书编号。如果团队里已经有一张证书而私钥不在这台手机上，请到 developer.apple.com 撤销那张 iOS Development 证书后再试。璃签不会自动撤销。")
        }
        let profileResponse = try await portal("account/ios/profile/createProvisioningProfile.action", fields: [
            "teamId": team.teamID,
            "provisioningProfileName": String("LiQian \(bundleID)".prefix(50)),
            "appIdId": appID,
            "distributionType": DeveloperPortal.developmentDistribution,
            "certificateIds": certificateID,
            "deviceIds": deviceID,
        ])
        guard let profileID = nestedString(profileResponse.data, keys: ["provisioningProfileId"]) else {
            throw LiQianError.apple(profileResponse.message ?? "没有创建开发描述文件。")
        }
        let profile = try await download("account/ios/profile/downloadProfileContent", query: [
            "teamId": team.teamID,
            "provisioningProfileId": profileID,
        ])
        let parsed = try ProvisioningProfile.parse(profile)
        if parsed.provisionsAllDevices {
            throw LiQianError.enterpriseNotAllowed
        }
        return PreparedSigning(
            material: SignMaterial(
                teamID: team.teamID,
                leafCertificate: certificate,
                intermediates: wwdrCertificates(),
                provisioningProfile: profile,
                signingTime: Date()
            ),
            signer: signer,
            teamName: team.name,
            reusedCertificate: reused
        )
    }

    private func xcodePortal(_ path: String, fields: [String: String]) async throws -> PortalBody {
        let action: String
        if path.contains("listTeams") {
            action = "listTeams.action"
        } else if path.contains("listDevices") {
            action = "ios/listDevices.action"
        } else if path.contains("addDevices") {
            action = "ios/addDevice.action"
        } else if path.contains("listAppIds") {
            action = "ios/listAppIds.action"
        } else if path.contains("addAppId") {
            action = "ios/addAppId.action"
        } else if path.contains("submitCertificateRequest") {
            action = "ios/submitDevelopmentCSR.action"
        } else if path.contains("listCertRequests") {
            action = "ios/listCertRequests.action"
        } else if path.contains("downloadCertificate") {
            action = "ios/downloadCertificateContent.action"
        } else if path.contains("createProvisioningProfile") || path.contains("downloadProfile") {
            action = "ios/downloadTeamProvisioningProfile.action"
        } else {
            action = path
        }
        var payload: [String: Any] = [
            "clientId": AppleEndpoints.xcodeClientID,
            "protocolVersion": AppleEndpoints.protocolVersion,
            "requestId": UUID().uuidString.uppercased(),
            "myacinfo": grandSlam.developerToken,
            "userLocale": ["zh_CN"],
        ]
        if let team = fields["teamId"] { payload["teamId"] = team }
        if let udid = fields["deviceNumbers"] { payload["deviceNumber"] = udid }
        if let name = fields["deviceNames"] ?? fields["name"] { payload["name"] = name }
        if let identifier = fields["identifier"] { payload["identifier"] = identifier }
        if let csr = fields["csrContent"] { payload["csrContent"] = csr }
        if let app = fields["appIdId"] { payload["appIdId"] = app }
        if let certificate = fields["certificateId"] ?? fields["certificateIds"] { payload["certificateIds"] = certificate }
        if let device = fields["deviceIds"] { payload["deviceIds"] = device }
        let body = try PropertyListSerialization.data(fromPropertyList: payload, format: .xml, options: 0)
        var components = URLComponents(
            url: AppleEndpoints.developerServices.appendingPathComponent("services/\(AppleEndpoints.protocolVersion)/\(action)"),
            resolvingAgainstBaseURL: false
        )!
        components.queryItems = [URLQueryItem(name: "clientId", value: AppleEndpoints.xcodeClientID)]
        var request = try appleRequest(components.url!, method: "POST")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        let response = try await send(request, secrets: [])
        guard (200...299).contains(response.status) else {
            throw LiQianError.apple(response.message ?? "开发者接口返回 HTTP \(response.status)。")
        }
        return response
    }

    private func unwrapPayload(_ data: Data) -> Data {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let embedded = firstBlob(plist), embedded.count > 64 else {
            return data
        }
        return embedded
    }

    private func firstBlob(_ value: Any) -> Data? {
        if let data = value as? Data, data.count > 64 { return data }
        if let text = value as? String, let data = Data(base64Encoded: text), data.count > 64 { return data }
        if let dict = value as? [String: Any] {
            for key in ["certContent", "certificate", "encodedProfile", "provisioningProfile", "profile"] {
                if let found = dict[key].flatMap({ firstBlob($0) }) { return found }
            }
            for child in dict.values {
                if let found = firstBlob(child) { return found }
            }
        } else if let list = value as? [Any] {
            for child in list {
                if let found = firstBlob(child) { return found }
            }
        }
        return nil
    }

    private func portal(_ path: String, fields: [String: String] = [:]) async throws -> PortalBody {
        if !grandSlam.developerToken.isEmpty {
            return try await xcodePortal(path, fields: fields)
        }
        var request = try appleRequest(AppleEndpoints.developer.appendingPathComponent("services-account/\(AppleEndpoints.protocolVersion)/\(path)"), method: "POST")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(DeveloperPortal.form(fields).utf8)
        for (key, value) in csrf {
            request.setValue(value, forHTTPHeaderField: key)
        }
        let response = try await send(request, secrets: [])
        if !(200...299).contains(response.status) {
            if path.contains("submitCertificateRequest") {
                return try await xcodeCertificateFallback(fields: fields, previous: response)
            }
            throw LiQianError.apple(response.message ?? "开发者网站返回 HTTP \(response.status)。")
        }
        return response
    }

    private func xcodeCertificateFallback(fields: [String: String], previous: PortalBody) async throws -> PortalBody {
        guard let myacinfo = cookies["myacinfo"], let team = fields["teamId"], let csr = fields["csrContent"] else {
            throw LiQianError.apple(previous.message ?? "开发者网站没有接受证书请求。")
        }
        let body: [String: Any] = [
            "clientId": AppleEndpoints.xcodeClientID,
            "protocolVersion": AppleEndpoints.protocolVersion,
            "requestId": UUID().uuidString.uppercased(),
            "teamId": team,
            "csrContent": csr,
            "myacinfo": myacinfo,
            "userLocale": ["zh_CN"],
        ]
        let plist = try PropertyListSerialization.data(fromPropertyList: body, format: .xml, options: 0)
        var components = URLComponents(url: AppleEndpoints.developerServices.appendingPathComponent("services/\(AppleEndpoints.protocolVersion)/ios/submitDevelopmentCSR.action"), resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "clientId", value: AppleEndpoints.xcodeClientID)]
        var request = try appleRequest(components.url!, method: "POST")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.httpBody = plist
        let response = try await send(request, secrets: [])
        let text = String(data: response.data, encoding: .utf8) ?? ""
        if text.localizedCaseInsensitiveContains("anisette") || text.localizedCaseInsensitiveContains("X-Apple-I-MD") {
            throw LiQianError.apple("Apple 要求本机 Anisette 设备校验数据。璃签不会把 Apple ID 密码交给第三方去生成它，这一步目前还做不完。网站登录已经用过，但证书接口没有接受这次会话。")
        }
        guard (200...299).contains(response.status) else {
            throw LiQianError.apple(previous.message ?? "开发者网站和 Xcode 接口都没有签发证书。")
        }
        return response
    }

    private func download(_ path: String, query: [String: String]) async throws -> Data {
        if !grandSlam.developerToken.isEmpty {
            return unwrapPayload(try await xcodePortal(path, fields: query).data)
        }
        var components = URLComponents(url: AppleEndpoints.developer.appendingPathComponent("services-account/\(AppleEndpoints.protocolVersion)/\(path)"), resolvingAgainstBaseURL: false)!
        components.queryItems = query.keys.sorted().map { URLQueryItem(name: $0, value: query[$0]) }
        var request = try appleRequest(components.url!)
        request.httpMethod = "GET"
        let response = try await send(request, secrets: [])
        guard (200...299).contains(response.status), !response.data.isEmpty else {
            throw LiQianError.apple("没有下载到证书或描述文件（HTTP \(response.status)）。")
        }
        return response.data
    }

    private func appleRequest(_ url: URL, method: String = "GET") throws -> URLRequest {
        try AppleEndpoints.requireApple(url)
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json, text/javascript, */*", forHTTPHeaderField: "Accept")
        request.setValue("XMLHttpRequest", forHTTPHeaderField: "X-Requested-With")
        request.setValue("LiQian/1.0", forHTTPHeaderField: "User-Agent")
        if !widgetKey.isEmpty {
            request.setValue(widgetKey, forHTTPHeaderField: "X-Apple-Widget-Key")
        }
        if !sessionID.isEmpty {
            request.setValue(sessionID, forHTTPHeaderField: "X-Apple-ID-Session-Id")
        }
        if !scnt.isEmpty {
            request.setValue(scnt, forHTTPHeaderField: "scnt")
        }
        if !cookies.isEmpty {
            request.setValue(cookies.map { "\($0.key)=\($0.value)" }.joined(separator: "; "), forHTTPHeaderField: "Cookie")
        }
        return request
    }

    private func send(_ request: URLRequest, secrets: [SecretString]) async throws -> PortalBody {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw LiQianError.apple("Apple 没有返回 HTTP 响应。")
        }
        absorb(http, url: request.url!)
        let raw = String(data: data, encoding: .utf8) ?? ""
        let text = DeveloperPortal.sanitized(raw, secrets: secrets)
        let parsed = try? JSONSerialization.jsonObject(with: data)
        let json = parsed as? [String: Any]
        let message: String? = (200...299).contains(http.statusCode) ? nil : AppleResponseText.message(status: http.statusCode, body: text)
        return PortalBody(status: http.statusCode, data: data, json: json, message: message)
    }

    private func absorb(_ response: HTTPURLResponse, url: URL) {
        let headers = response.allHeaderFields.reduce(into: [String: String]()) { result, item in
            if let key = item.key as? String, let value = item.value as? String {
                result[key] = value
            }
        }
        for cookie in HTTPCookie.cookies(withResponseHeaderFields: headers, for: url) {
            cookies[cookie.name] = cookie.value
        }
        for name in ["X-Apple-ID-Session-Id", "scnt", "csrf", "csrf_ts"] {
            if let value = response.value(forHTTPHeaderField: name), !value.isEmpty {
                if name == "X-Apple-ID-Session-Id" { sessionID = value }
                if name == "scnt" { scnt = value }
                if name == "csrf" || name == "csrf_ts" { csrf[name] = value }
            }
        }
    }

    private func match(_ data: Data, listKey: String, idKey: String, valueKey: String, equals: String) -> String? {
        guard let rows = try? DeveloperPortal.rows(data, key: listKey) else { return nil }
        return rows.first { row in
            let value = (row[valueKey] as? String) ?? ""
            return value.caseInsensitiveCompare(equals) == .orderedSame
        }?[idKey] as? String
    }

    private func nestedString(_ data: Data, keys: [String]) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: data) else {
            if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) {
                return findString(plist, keys: keys)
            }
            return nil
        }
        return findString(object, keys: keys)
    }

    private func findString(_ value: Any, keys: [String]) -> String? {
        if let dict = value as? [String: Any] {
            for key in keys {
                if let text = dict[key] as? String, !text.isEmpty { return text }
            }
            for child in dict.values {
                if let found = findString(child, keys: keys) { return found }
            }
        } else if let list = value as? [Any] {
            for child in list {
                if let found = findString(child, keys: keys) { return found }
            }
        }
        return nil
    }

    private func portalName(_ name: String, fallback: String) -> String {
        let scalars = name.unicodeScalars.filter { scalar in
            CharacterSet.alphanumerics.contains(scalar) || scalar == " "
        }
        let text = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        return text.count >= 3 ? String(text.prefix(40)) : fallback
    }

    private func deviceClass() -> String {
        UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
    }

    private func wwdrCertificates() -> [Data] {
        (Bundle.main.urls(forResourcesWithExtension: "cer", subdirectory: nil) ?? []).compactMap { try? Data(contentsOf: $0) }
    }

    private static func phoneID(in json: [String: Any]) -> Int? {
        if let phones = json["trustedPhoneNumbers"] as? [[String: Any]], let id = phones.first?["id"] as? Int {
            return id
        }
        return nil
    }
}

private struct PortalBody {
    var status: Int
    var data: Data
    var json: [String: Any]?
    var message: String?
    var cookies: [String: String] { [:] }
}

private final class RedirectStopper: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        if task.originalRequest?.url?.path == "/logout" {
            completionHandler(nil)
        } else {
            completionHandler(request)
        }
    }
}

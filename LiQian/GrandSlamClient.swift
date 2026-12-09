import CommonCrypto
import Foundation
import LiQianCore
import Security
import UIKit

struct AnisetteMaterial {
    var machineID: String
    var oneTimePassword: String
    var routingInfo: String
    var deviceID: String
    var localUser: String
    var serial: String
    var clientInfo: String
    var locale: String
    var timeZone: String
    var clientTime: String

    func cpd() -> [String: Any] {
        var values = httpHeaders()
        values["bootstrap"] = "true"
        values["icscrec"] = "true"
        values["pbe"] = "false"
        values["prkgen"] = "true"
        values["svct"] = "iCloud"
        values["loc"] = locale
        var plist: [String: Any] = [:]
        for (key, value) in values {
            if key == "bootstrap" || key == "icscrec" || key == "prkgen" {
                plist[key] = true
            } else if key == "pbe" {
                plist[key] = false
            } else {
                plist[key] = value
            }
        }
        return plist
    }

    func httpHeaders() -> [String: String] {
        [
            "X-Apple-I-Client-Time": clientTime,
            "X-Apple-I-TimeZone": timeZone,
            "X-Apple-Locale": locale,
            "X-Apple-I-MD": oneTimePassword,
            "X-Apple-I-MD-M": machineID,
            "X-Apple-I-MD-RINFO": routingInfo,
            "X-Apple-I-MD-LU": localUser,
            "X-Apple-I-SRL-NO": serial,
            "X-Mme-Device-Id": deviceID,
            "X-MMe-Client-Info": clientInfo,
        ]
    }
}

enum DeviceAnisette {
    static func fetch() throws -> AnisetteMaterial {
        guard let raw = LiQianCopyAnisette() as? [String: Any] else {
            throw LiQianError.apple("这台手机没有给出本机设备校验，GrandSlam 登录无法开始。")
        }
        let machine = string(raw["machineID"])
        let otp = string(raw["oneTimePassword"])
        guard !machine.isEmpty, !otp.isEmpty else {
            throw LiQianError.apple("这台手机没有给出本机设备校验，GrandSlam 登录无法开始。")
        }
        let deviceID = string(raw["deviceID"]).isEmpty ? stableDeviceID() : string(raw["deviceID"])
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return AnisetteMaterial(
            machineID: machine,
            oneTimePassword: otp,
            routingInfo: string(raw["routingInfo"]).isEmpty ? "17106176" : string(raw["routingInfo"]),
            deviceID: deviceID,
            localUser: Digests.hex(Digests.sha256(Data(deviceID.utf8))),
            serial: string(raw["serial"]).isEmpty ? "0" : string(raw["serial"]),
            clientInfo: string(raw["clientInfo"]).isEmpty ? "<iPhone> <iPhone OS;16.0;0> <com.liqian.signer/1.0>" : string(raw["clientInfo"]),
            locale: Locale.current.identifier.replacingOccurrences(of: "-", with: "_"),
            timeZone: TimeZone.current.identifier,
            clientTime: formatter.string(from: Date())
        )
    }

    private static func string(_ value: Any?) -> String {
        if let text = value as? String { return text }
        if let number = value as? NSNumber { return number.stringValue }
        return ""
    }

    private static func stableDeviceID() -> String {
        let key = "liqian.device-id"
        if let existing = UserDefaults.standard.string(forKey: key), !existing.isEmpty {
            return existing
        }
        let created = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
        UserDefaults.standard.set(created, forKey: key)
        return created
    }
}

final class GrandSlamClient {
    private(set) var developerToken = ""
    private var username = ""
    private var password: SecretString?
    private var identityToken = ""
    private var anisette: AnisetteMaterial?
    private let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        return URLSession(configuration: configuration)
    }()

    func signIn(username: String, password: SecretString) async throws -> LoginStep {
        self.username = username
        self.password = password
        let outcome = try await exchange(password: password)
        switch outcome {
        case .ready(let token):
            developerToken = token
            self.password = nil
            return .ready
        case .needsSecondFactor(let hint, let token):
            identityToken = token
            return .needsCode(hint)
        }
    }

    func submit(code: SecretString) async throws {
        guard let password, !identityToken.isEmpty else {
            throw LiQianError.apple("验证码会话已经结束，请重新登录。")
        }
        try await verify(code: code, path: "auth/verify/trusteddevice/securitycode", body: code.reveal { value in
            ["securityCode": ["code": value]]
        })
        var trust = try request(URL(string: "https://gsa.apple.com/auth/2sv/trust")!)
        trust.httpMethod = "GET"
        _ = try await send(trust)
        let outcome = try await exchange(password: password)
        guard case .ready(let token) = outcome else {
            throw LiQianError.apple("验证码之后还没有拿到开发者会话。")
        }
        developerToken = token
        self.password = nil
    }

    func sendSMS() async throws {
        guard !identityToken.isEmpty else {
            throw LiQianError.apple("请先登录，再发送短信验证码。")
        }
        try await verify(code: SecretString(""), path: "auth/verify/phone", body: [
            "phoneNumber": ["id": 1],
            "mode": "sms",
        ])
    }

    private enum Exchange {
        case ready(String)
        case needsSecondFactor(String, String)
    }

    private func exchange(password: SecretString) async throws -> Exchange {
        let anisette = try DeviceAnisette.fetch()
        self.anisette = anisette
        var secret = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, secret.count, &secret)
        guard status == errSecSuccess else {
            throw LiQianError.crypto("无法生成本次登录的随机数")
        }
        let client = SRP.Client(privateExponent: Data(secret))
        let started = try await post([
            "A2k": client.publicValue,
            "ps": ["s2k", "s2k_fo"],
            "u": username,
            "o": "init",
        ], anisette: anisette)
        let salt = data(started["s"])
        let serverPublic = data(started["B"])
        let iterations = integer(started["i"])
        let cookie = started["c"] as? String ?? ""
        let protocolName = started["sp"] as? String ?? "s2k"
        guard let salt, let serverPublic, iterations > 0, !cookie.isEmpty else {
            throw LiQianError.apple("GrandSlam 没有返回完整的登录参数。")
        }
        let derived = password.reveal { value in
            SRP.derivedKey(password: value, salt: salt, iterations: iterations, protocolName: protocolName)
        }
        let proof = try client.prove(username: username, salt: salt, serverPublic: serverPublic, derivedKey: derived)
        let completed = try await post([
            "c": cookie,
            "M1": proof.m1,
            "u": username,
            "o": "complete",
            "pt": ["com.apple.gs.xcode.auth", "com.apple.gs.developer.provisioning"],
        ], anisette: try DeviceAnisette.fetch())
        if let m2 = data(completed["M2"]),
           m2 != SRP.Client.expectedServerProof(clientPublic: proof.clientPublic, m1: proof.m1, sessionKey: proof.sessionKey) {
            throw LiQianError.apple("GrandSlam 会话校验没有通过。")
        }
        let spd = try decryptSPD(completed["spd"], sessionKey: proof.sessionKey)
        let adsid = spd["adsid"] as? String ?? ""
        let idms = spd["GsIdmsToken"] as? String ?? ""
        let authKind = (completed["au"] as? String) ?? ""
        if authKind.localizedCaseInsensitiveContains("secondary") || authKind.localizedCaseInsensitiveContains("trusted") {
            let token = Data("\(adsid):\(idms)".utf8).base64EncodedString()
            let hint = authKind.localizedCaseInsensitiveContains("phone") ? "请输入短信验证码。" : "请输入验证码。"
            return .needsSecondFactor(hint, token)
        }
        guard let developer = developerToken(in: spd) ?? (idms.isEmpty ? nil : idms) else {
            throw LiQianError.apple("登录完成了，但没有拿到开发者令牌。")
        }
        return .ready(developer)
    }

    private func post(_ parameters: [String: Any], anisette: AnisetteMaterial) async throws -> [String: Any] {
        let body = try PropertyListSerialization.data(
            fromPropertyList: GrandSlamMessage.envelope(cpd: anisette.cpd(), parameters: parameters),
            format: .xml,
            options: 0
        )
        var request = try request(GrandSlamMessage.endpoint)
        request.httpMethod = "POST"
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue(anisette.clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        request.httpBody = body
        let response = try await send(request)
        return try payload(response)
    }

    private func verify(code: SecretString, path: String, body: [String: Any]) async throws {
        let url = URL(string: "https://gsa.apple.com/\(path)")!
        var request = try request(url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(identityToken, forHTTPHeaderField: "X-Apple-Identity-Token")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        _ = code
        let response = try await send(request)
        guard (200...299).contains(response.status) || response.status == 204 else {
            throw LiQianError.apple("验证码没有通过（HTTP \(response.status)）。")
        }
    }

    private func request(_ url: URL) throws -> URLRequest {
        try AppleEndpoints.requireApple(url)
        var request = URLRequest(url: url)
        request.setValue("akd/1.0 CFNetwork/1496.0.7 Darwin/23.5.0", forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        if let anisette {
            for (key, value) in anisette.httpHeaders() where key != "X-MMe-Client-Info" {
                request.setValue(value, forHTTPHeaderField: key)
            }
        }
        if !identityToken.isEmpty {
            request.setValue(identityToken, forHTTPHeaderField: "X-Apple-Identity-Token")
        }
        return request
    }

    private func send(_ request: URLRequest) async throws -> (status: Int, data: Data) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw LiQianError.apple("Apple 没有返回 HTTP 响应。")
        }
        let text = String(data: data, encoding: .utf8) ?? ""
        if text.lowercased().contains("<html") || text.lowercased().contains("<!doctype") {
            throw LiQianError.apple(AppleResponseText.message(status: http.statusCode, body: text))
        }
        return (http.statusCode, data)
    }

    private func payload(_ response: (status: Int, data: Data)) throws -> [String: Any] {
        guard let plist = try? PropertyListSerialization.propertyList(from: response.data, options: [], format: nil) else {
            let text = String(data: response.data, encoding: .utf8) ?? ""
            throw LiQianError.apple(AppleResponseText.message(status: response.status, body: text))
        }
        let root = plist as? [String: Any] ?? [:]
        let status = root["Status"] as? [String: Any] ?? [:]
        let code = (status["ec"] as? Int) ?? (status["ec"] as? NSNumber)?.intValue ?? 0
        if code != 0 {
            let detail = status["em"] as? String ?? ""
            throw LiQianError.apple(AppleResponseText.message(status: response.status, body: detail, code: code))
        }
        if let nested = root["Response"] as? [String: Any] {
            var merged = nested
            if let au = status["au"] { merged["au"] = au }
            return merged
        }
        return root
    }

    private func decryptSPD(_ value: Any?, sessionKey: Data) throws -> [String: Any] {
        guard let encrypted = data(value), !encrypted.isEmpty else { return [:] }
        let material = SRP.spdKeyAndIV(sessionKey: sessionKey)
        guard let clear = aesCBCDecrypt(key: material.key, iv: material.iv, data: encrypted),
              let plist = try? PropertyListSerialization.propertyList(from: clear, options: [], format: nil) as? [String: Any] else {
            throw LiQianError.apple("登录会话无法解密。")
        }
        return plist
    }

    private func developerToken(in spd: [String: Any]) -> String? {
        guard let tokens = spd["t"] as? [String: Any] else { return nil }
        let preferred = tokens.keys.sorted { lhs, rhs in
            score(lhs) > score(rhs)
        }
        for key in preferred {
            if let entry = tokens[key] as? [String: Any], let token = entry["token"] as? String, !token.isEmpty {
                return token
            }
            if let token = tokens[key] as? String, !token.isEmpty {
                return token
            }
        }
        return nil
    }

    private func score(_ key: String) -> Int {
        let lower = key.lowercased()
        if lower.contains("xcode") { return 3 }
        if lower.contains("developer") || lower.contains("provision") { return 2 }
        return 1
    }

    private func data(_ value: Any?) -> Data? {
        if let data = value as? Data { return data }
        if let text = value as? String { return Data(base64Encoded: text) }
        return nil
    }

    private func integer(_ value: Any?) -> Int {
        if let number = value as? Int { return number }
        if let number = value as? NSNumber { return number.intValue }
        return 0
    }

    private func aesCBCDecrypt(key: Data, iv: Data, data: Data) -> Data? {
        var output = Data(count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let status = output.withUnsafeMutableBytes { outputRaw in
            data.withUnsafeBytes { dataRaw in
                key.withUnsafeBytes { keyRaw in
                    iv.withUnsafeBytes { ivRaw in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyRaw.baseAddress,
                            key.count,
                            ivRaw.baseAddress,
                            dataRaw.baseAddress,
                            data.count,
                            outputRaw.baseAddress,
                            outputRaw.count,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        return output.prefix(moved)
    }
}

import Foundation

public enum LockdownCodec {
    public static func frame(_ plist: [String: Any]) throws -> Data {
        let body = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        var data = Data()
        data.appendBE(UInt32(body.count))
        data.append(body)
        return data
    }

    /// Returns the next plist when `buffer` holds a complete frame.
    public static func takeFrame(_ buffer: Data) throws -> (plist: [String: Any], rest: Data)? {
        guard buffer.count >= 4 else { return nil }
        let length = Int(buffer.u32BE(0))
        guard length >= 0, length < 32 * 1024 * 1024 else {
            throw LiQianError.tunnel("配对通道返回了无法识别的长度")
        }
        guard buffer.count >= 4 + length else { return nil }
        let body = buffer.subdata(in: 4..<(4 + length))
        guard let plist = try PropertyListSerialization.propertyList(from: body, options: [], format: nil) as? [String: Any] else {
            throw LiQianError.tunnel("配对通道返回的不是 plist")
        }
        return (plist, buffer.subdata(in: (4 + length)..<buffer.count))
    }

    public static func tcpPort(fromLockdownValue value: Int) -> Int {
        Int(UInt16(value & 0xFFFF).byteSwapped)
    }
}

public enum UsbmuxCodec {
    public static func listDevices(tag: UInt32) throws -> Data {
        try packet([
            "MessageType": "ListDevices",
            "ClientVersionString": "LiQian",
            "ProgName": "LiQian",
        ], tag: tag)
    }

    public static func connect(deviceID: UInt32, portNetworkOrder: UInt32, tag: UInt32) throws -> Data {
        try packet([
            "MessageType": "Connect",
            "ClientVersionString": "LiQian",
            "ProgName": "LiQian",
            "DeviceID": Int(deviceID),
            "PortNumber": Int(portNetworkOrder),
        ], tag: tag)
    }

    public static func packet(_ plist: [String: Any], tag: UInt32) throws -> Data {
        let body = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        var data = Data()
        data.appendLE(UInt32(16 + body.count))
        data.appendLE(UInt32(1))
        data.appendLE(UInt32(8))
        data.appendLE(tag)
        data.append(body)
        return data
    }
}

public enum AFCCodec {
    public static let status: UInt64 = 0x01
    public static let makeDirectory: UInt64 = 0x09
    public static let fileOpen: UInt64 = 0x0D
    public static let fileOpenResult: UInt64 = 0x0E
    public static let fileWrite: UInt64 = 0x10
    public static let fileClose: UInt64 = 0x14
    public static let writeOnly: UInt64 = 3

    public struct Packet: Equatable {
        public var operation: UInt64
        public var payload: Data
        public var number: UInt64

        public init(operation: UInt64, payload: Data, number: UInt64) {
            self.operation = operation
            self.payload = payload
            self.number = number
        }
    }

    public static func encode(_ packet: Packet) -> Data {
        let entire = UInt64(40 + packet.payload.count)
        var data = Data("CFA6LPAA".utf8)
        data.appendLE(entire)
        data.appendLE(entire)
        data.appendLE(packet.number)
        data.appendLE(packet.operation)
        data.append(packet.payload)
        return data
    }

    public static func decode(_ data: Data) throws -> (Packet, Int)? {
        guard data.count >= 40 else { return nil }
        let magic = data.prefix(8)
        guard magic == Data("CFA6LPAA".utf8) else {
            throw LiQianError.tunnel("AFC 数据包头不正确")
        }
        let entire = Int(data.u64LE(8))
        guard entire >= 40, entire < 64 * 1024 * 1024 else {
            throw LiQianError.tunnel("AFC 数据包长度不正确")
        }
        guard data.count >= entire else { return nil }
        let packet = Packet(
            operation: data.u64LE(32),
            payload: data.subdata(in: 40..<entire),
            number: data.u64LE(24)
        )
        return (packet, entire)
    }

    public static func openFile(_ path: String, number: UInt64) -> Packet {
        var payload = Data()
        payload.appendLE(writeOnly)
        payload.append(contentsOf: path.utf8)
        payload.append(0)
        return Packet(operation: fileOpen, payload: payload, number: number)
    }

    public static func write(handle: UInt64, chunk: Data, number: UInt64) -> Packet {
        var payload = Data()
        payload.appendLE(handle)
        payload.append(chunk)
        return Packet(operation: fileWrite, payload: payload, number: number)
    }

    public static func close(handle: UInt64, number: UInt64) -> Packet {
        var payload = Data()
        payload.appendLE(handle)
        return Packet(operation: fileClose, payload: payload, number: number)
    }

    public static func makeDir(_ path: String, number: UInt64) -> Packet {
        var payload = Data(path.utf8)
        payload.append(0)
        return Packet(operation: makeDirectory, payload: payload, number: number)
    }
}

public enum InstallCommand {
    public static func install(packagePath: String, bundleIdentifier: String) -> [String: Any] {
        [
            "Command": "Install",
            "PackagePath": packagePath,
            "ClientOptions": [
                "PackageType": "Developer",
                "CFBundleIdentifier": bundleIdentifier,
            ],
        ]
    }

    public static func progress(_ plist: [String: Any]) -> (status: String, percent: Int?, error: String?) {
        let status = (plist["Status"] as? String) ?? (plist["Error"] as? String) ?? ""
        let percent = plist["PercentComplete"] as? Int
        let error = plist["Error"] as? String
        return (status, percent, error)
    }
}

public struct PairingRecord: CustomStringConvertible {
    public var hostID: String
    public var systemBUID: String
    public var hostCertificate: Data
    public var rootCertificate: Data
    public var deviceCertificate: Data
    public var hostPrivateKey: Data
    public var rootPrivateKey: Data
    public var escrowBag: Data

    public init(
        hostID: String,
        systemBUID: String,
        hostCertificate: Data,
        rootCertificate: Data,
        deviceCertificate: Data,
        hostPrivateKey: Data,
        rootPrivateKey: Data,
        escrowBag: Data
    ) {
        self.hostID = hostID
        self.systemBUID = systemBUID
        self.hostCertificate = hostCertificate
        self.rootCertificate = rootCertificate
        self.deviceCertificate = deviceCertificate
        self.hostPrivateKey = hostPrivateKey
        self.rootPrivateKey = rootPrivateKey
        self.escrowBag = escrowBag
    }

    public var description: String {
        "PairingRecord(host \(hostID.prefix(8))…)"
    }

    public static func parse(_ data: Data) throws -> PairingRecord {
        guard let root = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            throw LiQianError.tunnel("配对文件不是 plist")
        }
        guard let record = findRecord(root) else {
            throw LiQianError.tunnel("这份配对文件里没有 HostID 和证书。请导入 lockdown 或远程配对导出的文件。")
        }
        guard !record.hostID.isEmpty, !record.hostCertificate.isEmpty, !record.hostPrivateKey.isEmpty else {
            throw LiQianError.tunnel("配对文件缺少主机证书或私钥")
        }
        return record
    }

    public func plist() throws -> Data {
        let record: [String: Any] = [
            "HostID": hostID,
            "SystemBUID": systemBUID,
            "HostCertificate": hostCertificate,
            "RootCertificate": rootCertificate,
            "DeviceCertificate": deviceCertificate,
            "HostPrivateKey": hostPrivateKey,
            "RootPrivateKey": rootPrivateKey,
            "EscrowBag": escrowBag,
        ]
        return try PropertyListSerialization.data(fromPropertyList: record, format: .xml, options: 0)
    }

    public func pairRequest() -> [String: Any] {
        [
            "Label": "LiQian",
            "Request": "Pair",
            "ProtocolVersion": "2",
            "PairingOptions": ["ExtendedPairingErrors": true],
            "PairRecord": [
                "HostID": hostID,
                "SystemBUID": systemBUID,
                "HostCertificate": hostCertificate,
                "RootCertificate": rootCertificate,
            ],
        ]
    }

    public func startSessionRequest() -> [String: Any] {
        [
            "Label": "LiQian",
            "Request": "StartSession",
            "ProtocolVersion": "2",
            "HostID": hostID,
            "SystemBUID": systemBUID,
        ]
    }

    public func valueRequest(_ key: String) -> [String: Any] {
        [
            "Label": "LiQian",
            "Request": "GetValue",
            "Key": key,
        ]
    }

    public func startServiceRequest(_ service: String) -> [String: Any] {
        var request: [String: Any] = [
            "Label": "LiQian",
            "Request": "StartService",
            "Service": service,
        ]
        if !escrowBag.isEmpty {
            request["EscrowBag"] = escrowBag
        }
        return request
    }

    public static func explain(_ error: String) -> String {
        switch error {
        case "PairingDialogResponsePending":
            return "系统正在等待你点“信任”。请在这台手机上确认，然后再试一次。"
        case "UserDeniedPairing":
            return "配对被拒绝了。"
        case "PasswordProtected":
            return "请先解锁这台手机，再重新配对。"
        case "InvalidHostID":
            return "配对记录和这台设备对不上。iOS 27 以下需要重新从电脑导出配对文件。"
        case "InvalidService":
            return "lockdown 没有提供安装服务。iOS 17 到 26 经常把安装服务放在 RemoteXPC 隧道里，这一层还没有实现。签名好的 IPA 仍然可以导出。"
        default:
            return "配对通道返回：\(error)"
        }
    }

    private static func findRecord(_ value: Any) -> PairingRecord? {
        guard let dict = value as? [String: Any] else { return nil }
        if dict["HostID"] != nil || dict["HostCertificate"] != nil {
            return PairingRecord(
                hostID: dict["HostID"] as? String ?? "",
                systemBUID: dict["SystemBUID"] as? String ?? "",
                hostCertificate: dataValue(dict["HostCertificate"]),
                rootCertificate: dataValue(dict["RootCertificate"]),
                deviceCertificate: dataValue(dict["DeviceCertificate"]),
                hostPrivateKey: dataValue(dict["HostPrivateKey"]),
                rootPrivateKey: dataValue(dict["RootPrivateKey"]),
                escrowBag: dataValue(dict["EscrowBag"])
            )
        }
        for child in dict.values {
            if let found = findRecord(child) { return found }
            if let list = child as? [Any] {
                for item in list {
                    if let found = findRecord(item) { return found }
                }
            }
        }
        return nil
    }

    private static func dataValue(_ value: Any?) -> Data {
        if let data = value as? Data { return data }
        if let text = value as? String { return Data(text.utf8) }
        return Data()
    }
}

public enum PairingCertificates {
    public static func make(rootKey: RSAKeySigning, hostKey: RSAKeySigning, now: Date = Date()) throws -> (root: Data, host: Data) {
        let start = now.addingTimeInterval(-86_400)
        let end = now.addingTimeInterval(86_400 * 3_650)
        let root = try PairingCertificateBuilder.selfSigned(
            commonName: "LiQian Root",
            key: rootKey,
            isCA: true,
            serial: serial(),
            notBefore: start,
            notAfter: end
        )
        let host = try PairingCertificateBuilder.issued(
            subjectCommonName: "LiQian Host",
            subjectKey: hostKey,
            issuerCommonName: "LiQian Root",
            issuerKey: rootKey,
            serial: serial(),
            notBefore: start,
            notAfter: end
        )
        return (root, host)
    }

    private static func serial() -> Data {
        var bytes = (0..<8).map { _ in UInt8.random(in: 0...255) }
        bytes[0] &= 0x7F
        if bytes[0] == 0 { bytes[0] = 1 }
        return Data(bytes)
    }
}

public enum Hashcash {
    public static func mint(bits: Int, challenge: String, date: Date = Date()) throws -> String {
        guard (1...18).contains(bits) else {
            throw LiQianError.apple("Apple 要求的登录校验难度超出本应用会计算的范围")
        }
        let stamp = stampDate(date)
        for counter in 0..<5_000_000 {
            let token = "1:\(bits):\(stamp):\(challenge)::\(counter)"
            if leadingZeroBits(Digests.sha1(Data(token.utf8))) >= bits {
                return token
            }
        }
        throw LiQianError.apple("计算 Apple 登录校验没有在限制步数内完成")
    }

    public static func leadingZeroBits(_ digest: Data) -> Int {
        var count = 0
        for byte in digest {
            if byte == 0 {
                count += 8
                continue
            }
            var mask: UInt8 = 0x80
            while mask > 0 && byte & mask == 0 {
                count += 1
                mask >>= 1
            }
            break
        }
        return count
    }

    private static func stampDate(_ date: Date) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? TimeZone(identifier: "UTC")!
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        return String(
            format: "%04d%02d%02d%02d%02d%02d",
            parts.year ?? 1970,
            parts.month ?? 1,
            parts.day ?? 1,
            parts.hour ?? 0,
            parts.minute ?? 0,
            parts.second ?? 0
        )
    }
}


public enum PairingFileHint {
    /// Windows lockdown records are named after the device UDID. The plist itself has no UDID field.
    public static func udid(fromFileName filename: String) -> String? {
        let base = (filename as NSString).deletingPathExtension
        let modern = #"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}$"#
        let legacy = #"^[0-9A-Fa-f]{40}$"#
        if base.range(of: modern, options: .regularExpression) != nil { return base }
        if base.range(of: legacy, options: .regularExpression) != nil { return base }
        return nil
    }
}

public enum RSAPrivateKeyFormat {
    /// iOS `SecKeyCreateWithData` expects an RSA private key in PKCS#1.
    /// Apple lockdown pairing files store the host key as PKCS#8 (`BEGIN PRIVATE KEY`).
    public static func pkcs1(from data: Data) -> Data {
        let der = pemBody(data) ?? data
        return unwrapPKCS8(der) ?? der
    }

    private static func pemBody(_ data: Data) -> Data? {
        guard let text = String(data: data, encoding: .utf8), text.contains("-----") else { return nil }
        let body = text.split(whereSeparator: \.isNewline).filter { !$0.contains("-----") }.joined()
        return Data(base64Encoded: body)
    }

    private static func unwrapPKCS8(_ der: Data) -> Data? {
        var offset = 0
        guard let outer = readTLV(der, offset: &offset), outer.tag == 0x30 else { return nil }
        var inner = 0
        let content = outer.content
        guard let version = readTLV(content, offset: &inner), version.tag == 0x02 else { return nil }
        guard let algorithm = readTLV(content, offset: &inner), algorithm.tag == 0x30 else { return nil }
        guard algorithm.content.contains(Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])) else { return nil }
        guard let key = readTLV(content, offset: &inner), key.tag == 0x04 else { return nil }
        guard key.content.first == 0x30 else { return nil }
        return key.content
    }

    private struct TLV {
        var tag: UInt8
        var content: Data
    }

    private static func readTLV(_ data: Data, offset: inout Int) -> TLV? {
        guard offset < data.count else { return nil }
        let tag = data[offset]
        offset += 1
        guard offset < data.count else { return nil }
        let first = data[offset]
        offset += 1
        var length = 0
        if first & 0x80 == 0 {
            length = Int(first)
        } else {
            let count = Int(first & 0x7F)
            guard count > 0, count <= 4, offset + count <= data.count else { return nil }
            for _ in 0..<count {
                length = (length << 8) | Int(data[offset])
                offset += 1
            }
        }
        guard length >= 0, offset + length <= data.count else { return nil }
        let content = data.subdata(in: offset..<(offset + length))
        offset += length
        return TLV(tag: tag, content: content)
    }
}

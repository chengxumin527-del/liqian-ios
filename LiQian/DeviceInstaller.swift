import Darwin
import Foundation
import Security
import LiQianCore

struct TunnelStatus: Equatable {
    var reachable: Bool
    var detail: String
}

final class DeviceInstaller {
    func probe(host: String, lockdownPort: Int, usbmuxPort: Int) -> TunnelStatus {
        guard TunnelAddress.isAllowed(host) else {
            return TunnelStatus(reachable: false, detail: "通道地址必须是本机或局域网地址。")
        }
        do {
            let session = try connectDevice(host: host, lockdownPort: lockdownPort, usbmuxPort: usbmuxPort)
            let answer = try session.request(["Label": "LiQian", "Request": "QueryType"])
            session.close()
            let kind = (answer["Type"] as? String) ?? "已连接"
            return TunnelStatus(reachable: true, detail: "已连上本机通道：\(kind)")
        } catch {
            return TunnelStatus(reachable: false, detail: liqianMessage(error))
        }
    }

    func readUDID(host: String, lockdownPort: Int, usbmuxPort: Int, record: PairingRecord) throws -> String {
        let session = try openedSession(host: host, lockdownPort: lockdownPort, usbmuxPort: usbmuxPort, record: record)
        defer { session.close() }
        let answer = try session.request(record.valueRequest("UniqueDeviceID"))
        if let error = answer["Error"] as? String {
            throw LiQianError.tunnel(PairingRecord.explain(error))
        }
        guard let udid = answer["Value"] as? String, udid.count >= 20 else {
            throw LiQianError.tunnel("通道没有返回 UDID。")
        }
        return udid
    }

    func selfPair(host: String, lockdownPort: Int, usbmuxPort: Int) throws -> PairingRecord {
        let hostKey = try permanentKey(tag: "com.liqian.signer.pair.host", label: "LiQian Host")
        let rootKey = try permanentKey(tag: "com.liqian.signer.pair.root", label: "LiQian Root")
        let certificates = try PairingCertificates.make(rootKey: SecRSASigner(key: rootKey), hostKey: SecRSASigner(key: hostKey))
        var record = PairingRecord(
            hostID: UUID().uuidString.uppercased(),
            systemBUID: UUID().uuidString.uppercased(),
            hostCertificate: certificates.host,
            rootCertificate: certificates.root,
            deviceCertificate: Data(),
            hostPrivateKey: try exportedKey(hostKey),
            rootPrivateKey: try exportedKey(rootKey),
            escrowBag: Data()
        )
        let session = try connectDevice(host: host, lockdownPort: lockdownPort, usbmuxPort: usbmuxPort)
        defer { session.close() }
        _ = try session.request(["Label": "LiQian", "Request": "QueryType"])
        let paired = try session.request(record.pairRequest())
        if let error = paired["Error"] as? String {
            throw LiQianError.tunnel(PairingRecord.explain(error))
        }
        if let device = paired["DeviceCertificate"] as? Data {
            record.deviceCertificate = device
        }
        if let bag = paired["EscrowBag"] as? Data {
            record.escrowBag = bag
        }
        let started = try session.request(record.startSessionRequest())
        if let error = started["Error"] as? String {
            throw LiQianError.tunnel(PairingRecord.explain(error))
        }
        if (started["EnableSessionSSL"] as? Bool) == true {
            let identity = try identity(certificate: record.hostCertificate, key: hostKey, label: "LiQian Host")
            try session.upgrade(identity: identity, pinnedCertificate: record.deviceCertificate)
        }
        return record
    }

    func install(
        ipa: Data,
        bundleIdentifier: String,
        host: String,
        lockdownPort: Int,
        usbmuxPort: Int,
        record: PairingRecord,
        progress: @escaping (String, Int?) -> Void
    ) throws {
        let session = try openedSession(host: host, lockdownPort: lockdownPort, usbmuxPort: usbmuxPort, record: record)
        defer { session.close() }
        progress("正在上传安装包", 0)
        let filename = "liqian-\(UUID().uuidString).ipa"
        let afc = try service(session, name: "com.apple.afc", record: record)
        defer { afc.close() }
        _ = try? afc.exchange(AFCCodec.makeDir("/PublicStaging", number: 1))
        let opened = try afc.exchange(AFCCodec.openFile("/PublicStaging/\(filename)", number: 2))
        guard opened.payload.count >= 8 else {
            throw LiQianError.tunnel("安装服务没有接受安装包。")
        }
        let handle = opened.payload.u64LE(0)
        var offset = 0
        var number: UInt64 = 3
        while offset < ipa.count {
            let end = min(offset + 32_768, ipa.count)
            let wrote = try afc.exchange(AFCCodec.write(handle: handle, chunk: ipa.subdata(in: offset..<end), number: number))
            if wrote.operation == AFCCodec.status, wrote.payload.count >= 8, wrote.payload.u64LE(0) != 0 {
                throw LiQianError.tunnel("上传安装包失败。")
            }
            offset = end
            number += 1
            progress("正在上传安装包", min(70, offset * 70 / max(ipa.count, 1)))
        }
        _ = try afc.exchange(AFCCodec.close(handle: handle, number: number))
        progress("正在请求系统安装", 75)
        let installer = try service(session, name: "com.apple.mobile.installation_proxy", record: record)
        defer { installer.close() }
        try installer.send(InstallCommand.install(packagePath: "PublicStaging/\(filename)", bundleIdentifier: bundleIdentifier))
        while true {
            let message = try installer.receive()
            let update = InstallCommand.progress(message)
            if let error = update.error, !error.isEmpty, error != "Complete" {
                throw LiQianError.tunnel(PairingRecord.explain(error))
            }
            if let percent = update.percent {
                progress("正在安装", 75 + percent / 4)
            }
            if update.status == "Complete" {
                progress("安装完成", 100)
                return
            }
            if message["Status"] == nil && message["Error"] == nil && message["PercentComplete"] == nil {
                throw LiQianError.tunnel("安装服务中断了。签名好的 IPA 仍然可以导出。")
            }
        }
    }

    private func openedSession(host: String, lockdownPort: Int, usbmuxPort: Int, record: PairingRecord) throws -> LockdownSession {
        let session = try connectDevice(host: host, lockdownPort: lockdownPort, usbmuxPort: usbmuxPort)
        _ = try session.request(["Label": "LiQian", "Request": "QueryType"])
        let started = try session.request(record.startSessionRequest())
        if let error = started["Error"] as? String {
            session.close()
            throw LiQianError.tunnel(PairingRecord.explain(error))
        }
        if (started["EnableSessionSSL"] as? Bool) == true {
            let key = try importKey(normalizeKey(record.hostPrivateKey), tag: "com.liqian.signer.pair.host", label: "LiQian Host")
            let identity = try identity(certificate: normalizeCertificate(record.hostCertificate), key: key, label: "LiQian Host")
            try session.upgrade(identity: identity, pinnedCertificate: normalizeCertificate(record.deviceCertificate))
        }
        return session
    }

    private func connectDevice(host: String, lockdownPort: Int, usbmuxPort: Int) throws -> LockdownSession {
        guard TunnelAddress.isAllowed(host) else {
            throw LiQianError.tunnel("通道地址必须是本机或局域网地址，不能把安装包发到公网。")
        }
        if let socket = try? connect(host: host, port: lockdownPort) {
            let session = LockdownSession(socket: socket)
            do {
                _ = try session.request(["Label": "LiQian", "Request": "QueryType"])
                return session
            } catch {
                session.close()
            }
        }
        if let socket = try? connect(host: host, port: usbmuxPort) {
            let session = LockdownSession(socket: socket)
            let listed = try session.usbmux(try UsbmuxCodec.listDevices(tag: 1))
            let deviceID = firstDeviceID(listed) ?? 1
            let networkPort = UInt32(UInt16(lockdownPort).bigEndian)
            let connected = try session.usbmux(try UsbmuxCodec.connect(deviceID: UInt32(deviceID), portNetworkOrder: networkPort, tag: 2))
            let number = connected["Number"] as? Int ?? 0
            guard number == 0 else {
                session.close()
                throw LiQianError.tunnel("usbmux 没有转到 lockdown。请确认 LocalDevVPN 已连接，Wi-Fi 已打开。")
            }
            return session
        }
        throw LiQianError.tunnel("没有连上 \(host)。请打开 Wi-Fi，并在 LocalDevVPN 里连接。iOS 17 到 26 的 RemoteXPC 隧道还没有实现；签名好的 IPA 仍然可以导出。")
    }

    private func service(_ session: LockdownSession, name: String, record: PairingRecord) throws -> ServiceLink {
        let answer = try session.request(record.startServiceRequest(name))
        if let error = answer["Error"] as? String {
            throw LiQianError.tunnel(PairingRecord.explain(error))
        }
        guard let portValue = answer["Port"] as? Int else {
            throw LiQianError.tunnel("\(name) 没有返回端口。")
        }
        let port = LockdownCodec.tcpPort(fromLockdownValue: portValue)
        let socket = try connect(host: session.host, port: port)
        let link = ServiceLink(socket: socket)
        if (answer["EnableServiceSSL"] as? Bool) == true {
            let key = try importKey(normalizeKey(record.hostPrivateKey), tag: "com.liqian.signer.pair.host", label: "LiQian Host")
            let identity = try identity(certificate: normalizeCertificate(record.hostCertificate), key: key, label: "LiQian Host")
            try link.upgrade(identity: identity, pinnedCertificate: normalizeCertificate(record.deviceCertificate))
        }
        return link
    }

    private func connect(host: String, port: Int) throws -> PairingSocket {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw LiQianError.tunnel("无法打开本地套接字。") }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 20, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(UInt16(port).bigEndian)
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else {
            close(fd)
            throw LiQianError.tunnel("通道地址无法解析。")
        }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if connected != 0 && errno != EINPROGRESS {
            close(fd)
            throw LiQianError.tunnel("连接 \(host):\(port) 失败。")
        }
        var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let ready = poll(&poller, 1, 8_000)
        if ready <= 0 {
            close(fd)
            throw LiQianError.tunnel("连接 \(host):\(port) 超时。请确认 LocalDevVPN 和 Wi-Fi。")
        }
        _ = fcntl(fd, F_SETFL, flags)
        return PairingSocket(fd: fd, host: host)
    }

    private func permanentKey(tag: String, label: String) throws -> SecKey {
        if let existing = key(tag: tag) { return existing }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrLabel as String: label,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ],
        ]
        var error: Unmanaged<CFError>?
        guard let created = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw LiQianError.crypto("无法生成本机配对密钥")
        }
        return created
    }

    private func importKey(_ data: Data, tag: String, label: String) throws -> SecKey {
        if let existing = key(tag: tag) { return existing }
        var error: Unmanaged<CFError>?
        guard let created = SecKeyCreateWithData(data as CFData, [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ] as CFDictionary, &error) else {
            throw LiQianError.tunnel("配对文件里的主机私钥无法导入。请重新导出配对文件。")
        }
        let add: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: created,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrLabel as String: label,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        SecItemAdd(add as CFDictionary, nil)
        return created
    }

    private func key(tag: String) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        return (item as! SecKey)
    }

    private func identity(certificate der: Data, key: SecKey, label: String) throws -> SecIdentity {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw LiQianError.tunnel("配对证书无法读取。")
        }
        let add: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate,
            kSecAttrLabel as String: label,
        ]
        SecItemAdd(add as CFDictionary, nil)
        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecAttrLabel as String: label,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else {
            throw LiQianError.tunnel("系统没有把配对证书和私钥配成 TLS 身份，加密的 lockdown 会话还建不起来。签名好的 IPA 仍然可以导出。")
        }
        return (item as! SecIdentity)
    }

    private func exportedKey(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) else {
            throw LiQianError.crypto("无法保存配对私钥")
        }
        return data as Data
    }

    private func firstDeviceID(_ plist: [String: Any]) -> Int? {
        if let list = plist["DeviceList"] as? [[String: Any]] {
            return list.first?["DeviceID"] as? Int
        }
        return nil
    }
}

private final class PairingSocket {
    let fd: Int32
    let host: String
    var context: SSLContext?
    private var didClose = false
    init(fd: Int32, host: String) {
        self.fd = fd
        self.host = host
    }
    deinit { close() }
    func close() {
        guard !didClose else { return }
        didClose = true
        if let context {
            SSLClose(context)
        }
        Darwin.close(fd)
    }
}

private final class LockdownSession {
    let socket: PairingSocket
    var buffer = Data()
    var secured = false
    var host: String { socket.host }

    init(socket: PairingSocket) { self.socket = socket }

    func request(_ plist: [String: Any]) throws -> [String: Any] {
        try send(plist)
        return try receive()
    }

    func usbmux(_ packet: Data) throws -> [String: Any] {
        try writeAll(packet)
        let header = try read(16)
        let length = Int(header.u32LE(0))
        guard length >= 16 else { throw LiQianError.tunnel("usbmux 响应不完整") }
        let body = try read(length - 16)
        guard let plist = try PropertyListSerialization.propertyList(from: body, options: [], format: nil) as? [String: Any] else {
            throw LiQianError.tunnel("usbmux 响应无法读取")
        }
        return plist
    }

    func upgrade(identity: SecIdentity, pinnedCertificate: Data) throws {
        guard pinnedCertificate.isEmpty == false else {
            throw LiQianError.tunnel("配对记录里没有设备证书，不能校验加密通道。")
        }
        guard let context = SSLCreateContext(nil, .clientSide, .streamType) else {
            throw LiQianError.tunnel("无法建立配对加密。")
        }
        SSLSetIOFuncs(context, lockdownRead, lockdownWrite)
        SSLSetConnection(context, Unmanaged.passUnretained(socket).toOpaque())
        SSLSetCertificate(context, [identity] as CFArray)
        SSLSetSessionOption(context, .breakOnServerAuth, true)
        var status = SSLHandshake(context)
        var turns = 0
        while turns < 30 && (status == errSSLWouldBlock || status == errSSLPeerAuthCompleted) {
            if status == errSSLPeerAuthCompleted {
                var trust: SecTrust?
                SSLCopyPeerTrust(context, &trust)
                guard let trust, let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
                    throw LiQianError.tunnel("没有读到设备证书。")
                }
                let presented = SecCertificateCopyData(leaf) as Data
                guard presented == pinnedCertificate else {
                    throw LiQianError.tunnel("设备证书和配对记录不一致，已停止。")
                }
            }
            status = SSLHandshake(context)
            turns += 1
        }
        guard status == errSecSuccess else {
            throw LiQianError.tunnel("配对加密没有完成。签名好的 IPA 仍然可以导出。")
        }
        socket.context = context
        secured = true
    }

    func send(_ plist: [String: Any]) throws {
        try writeAll(LockdownCodec.frame(plist))
    }

    func receive() throws -> [String: Any] {
        while true {
            if let frame = try LockdownCodec.takeFrame(buffer) {
                buffer = frame.rest
                return frame.plist
            }
            let chunk = try read(4096)
            buffer.append(chunk)
        }
    }

    func close() { socket.close() }

    private func writeAll(_ data: Data) throws {
        var offset = 0
        while offset < data.count {
            let wrote: Int = try data.withUnsafeBytes { raw in
                let base = raw.bindMemory(to: UInt8.self).baseAddress! + offset
                if secured, let context = socket.context {
                    var processed = 0
                    let status = SSLWrite(context, base, data.count - offset, &processed)
                    if status != errSecSuccess && status != errSSLWouldBlock {
                        throw LiQianError.tunnel("写入配对通道失败。")
                    }
                    return processed
                }
                let count = Darwin.send(socket.fd, base, data.count - offset, 0)
                if count < 0 { throw LiQianError.tunnel("写入配对通道失败。") }
                return count
            }
            if wrote == 0 { throw LiQianError.tunnel("配对通道已关闭。") }
            offset += wrote
        }
    }

    private func read(_ count: Int) throws -> Data {
        var storage = [UInt8](repeating: 0, count: count)
        let readCount: Int = try storage.withUnsafeMutableBytes { raw in
            let base = raw.bindMemory(to: UInt8.self).baseAddress!
            if secured, let context = socket.context {
                var processed = 0
                let status = SSLRead(context, base, count, &processed)
                if status != errSecSuccess && status != errSSLWouldBlock && processed == 0 {
                    throw LiQianError.tunnel("读取配对通道失败。")
                }
                return processed
            }
            let amount = recv(socket.fd, base, count, 0)
            if amount < 0 { throw LiQianError.tunnel("读取配对通道失败。") }
            return amount
        }
        guard readCount > 0 else { throw LiQianError.tunnel("配对通道已关闭。") }
        return Data(storage.prefix(readCount))
    }
}

private final class ServiceLink {
    let socket: PairingSocket
    var buffer = Data()
    private var secured = false
    init(socket: PairingSocket) { self.socket = socket }

    func upgrade(identity: SecIdentity, pinnedCertificate: Data) throws {
        let session = LockdownSession(socket: socket)
        try session.upgrade(identity: identity, pinnedCertificate: pinnedCertificate)
        secured = true
    }

    func send(_ plist: [String: Any]) throws {
        let session = LockdownSession(socket: socket)
        session.secured = secured
        try session.send(plist)
    }

    func receive() throws -> [String: Any] {
        let session = LockdownSession(socket: socket)
        session.secured = secured
        session.buffer = buffer
        let plist = try session.receive()
        buffer = session.buffer
        return plist
    }

    func exchange(_ packet: AFCCodec.Packet) throws -> AFCCodec.Packet {
        let bytes = AFCCodec.encode(packet)
        let session = LockdownSession(socket: socket)
        session.secured = secured
        try session.writeAllProxy(bytes)
        var incoming = Data()
        while true {
            incoming.append(try session.readProxy(4096))
            if let decoded = try AFCCodec.decode(incoming) {
                return decoded.0
            }
        }
    }

    func close() { socket.close() }
}

private extension LockdownSession {
    func writeAllProxy(_ data: Data) throws { try writeAll(data) }
    func readProxy(_ count: Int) throws -> Data { try read(count) }
}

private func lockdownRead(_ connection: SSLConnectionRef, _ data: UnsafeMutableRawPointer, _ length: UnsafeMutablePointer<Int>) -> OSStatus {
    let socket = Unmanaged<PairingSocket>.fromOpaque(connection).takeUnretainedValue()
    let amount = recv(socket.fd, data, length.pointee, 0)
    if amount > 0 {
        length.pointee = amount
        return errSecSuccess
    }
    length.pointee = 0
    if errno == EAGAIN || errno == EWOULDBLOCK { return errSSLWouldBlock }
    return errSSLClosedAbort
}

private func lockdownWrite(_ connection: SSLConnectionRef, _ data: UnsafeRawPointer, _ length: UnsafeMutablePointer<Int>) -> OSStatus {
    let socket = Unmanaged<PairingSocket>.fromOpaque(connection).takeUnretainedValue()
    let amount = Darwin.send(socket.fd, data, length.pointee, 0)
    if amount > 0 {
        length.pointee = amount
        return errSecSuccess
    }
    length.pointee = 0
    if errno == EAGAIN || errno == EWOULDBLOCK { return errSSLWouldBlock }
    return errSSLClosedAbort
}

private func normalizeKey(_ data: Data) -> Data { RSAPrivateKeyFormat.pkcs1(from: data) }
private func normalizeCertificate(_ data: Data) -> Data { der(fromPEM: data) ?? data }

private func der(fromPEM data: Data) -> Data? {
    guard let text = String(data: data, encoding: .utf8), text.contains("-----") else { return nil }
    let body = text.split(separator: "\n").filter { !$0.contains("-----") }.joined()
    return Data(base64Encoded: body)
}

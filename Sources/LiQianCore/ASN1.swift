import Foundation

enum ASN1 {
    static let oidSHA256: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
    static let oidRSA: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
    static let oidSHA256WithRSA: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]
    static let oidData: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]
    static let oidSignedData: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]
    static let oidContentType: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03]
    static let oidMessageDigest: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]
    static let oidSigningTime: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05]
    static let oidCommonName: [UInt8] = [0x55, 0x04, 0x03]
    static let oidBasicConstraints: [UInt8] = [0x55, 0x1D, 0x13]
    static let oidKeyUsage: [UInt8] = [0x55, 0x1D, 0x0F]
    static let oidSubjectKeyIdentifier: [UInt8] = [0x55, 0x1D, 0x0E]

    static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        var out = Data([tag])
        out.append(lengthBytes(content.count))
        out.append(content)
        return out
    }

    static func lengthBytes(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var value = length
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)]) + Data(bytes)
    }

    static func sequence(_ parts: [Data]) -> Data {
        tlv(0x30, parts.reduce(into: Data()) { $0.append($1) })
    }

    static func set(_ parts: [Data]) -> Data {
        let sorted = parts.sorted { $0.lexicographicallyPrecedes($1) }
        return tlv(0x31, sorted.reduce(into: Data()) { $0.append($1) })
    }

    static func integer(_ magnitude: Data) -> Data {
        var body = magnitude
        while body.count > 1 && body[body.startIndex] == 0 && body[body.startIndex + 1] < 0x80 {
            body.removeFirst()
        }
        if body.isEmpty {
            body = Data([0])
        }
        if body[body.startIndex] >= 0x80 {
            body.insert(0, at: 0)
        }
        return tlv(0x02, body)
    }

    static func bitString(_ payload: Data, unusedBits: UInt8 = 0) -> Data {
        var content = Data([unusedBits])
        content.append(payload)
        return tlv(0x03, content)
    }

    static func octetString(_ data: Data) -> Data { tlv(0x04, data) }
    static func null() -> Data { Data([0x05, 0x00]) }
    static func oid(_ body: [UInt8]) -> Data { tlv(0x06, Data(body)) }
    static func utf8(_ text: String) -> Data { tlv(0x0C, Data(text.utf8)) }
    static func utcTime(_ text: String) -> Data { tlv(0x17, Data(text.utf8)) }
    static func boolean(_ value: Bool) -> Data { Data([0x01, 0x01, value ? 0xFF : 0x00]) }

    static func sha256Algorithm() -> Data { sequence([oid(oidSHA256)]) }

    static func sha256WithRSAAlgorithm() -> Data {
        sequence([oid(oidSHA256WithRSA), null()])
    }

    static func rsaAlgorithm() -> Data {
        sequence([oid(oidRSA), null()])
    }

    static func utcTime(from date: Date) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        let year = (parts.year ?? 0) % 100
        return String(
            format: "%02d%02d%02d%02d%02d%02dZ",
            year,
            parts.month ?? 1,
            parts.day ?? 1,
            parts.hour ?? 0,
            parts.minute ?? 0,
            parts.second ?? 0
        )
    }

    static func commonName(_ name: String) -> Data {
        set([
            sequence([
                oid(oidCommonName),
                utf8(name),
            ]),
        ])
    }
}

struct DERNode {
    var tag: UInt8
    var content: Data
    var raw: Data
    var children: [DERNode]
}

enum DER {
    static func parse(_ data: Data) throws -> DERNode {
        let (node, consumed) = try parseNode(data, at: 0)
        guard consumed == data.count else {
            throw LiQianError.crypto("证书或签名的 DER 长度不完整")
        }
        return node
    }

    static func parseNode(_ data: Data, at start: Int) throws -> (DERNode, Int) {
        guard start < data.count else {
            throw LiQianError.crypto("DER 提前结束")
        }
        let tag = data[data.startIndex + start]
        var cursor = start + 1
        guard cursor < data.count else {
            throw LiQianError.crypto("DER 缺少长度")
        }
        var length = Int(data[data.startIndex + cursor])
        cursor += 1
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard count > 0, count <= 4, cursor + count <= data.count else {
                throw LiQianError.crypto("DER 长度字段无效")
            }
            length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(data[data.startIndex + cursor])
                cursor += 1
            }
        }
        guard cursor + length <= data.count else {
            throw LiQianError.crypto("DER 内容超出数据")
        }
        let contentStart = data.startIndex + cursor
        let contentEnd = contentStart + length
        let content = data[contentStart..<contentEnd]
        let raw = data[(data.startIndex + start)..<contentEnd]
        var children: [DERNode] = []
        if tag & 0x20 != 0 {
            var childCursor = 0
            let childData = Data(content)
            while childCursor < childData.count {
                let (child, used) = try parseNode(childData, at: childCursor)
                children.append(child)
                childCursor = used
            }
        }
        return (DERNode(tag: tag, content: Data(content), raw: Data(raw), children: children), cursor + length)
    }
}

enum CertificateFields {
    static func issuerAndSerial(_ certificate: Data) throws -> (issuer: Data, serial: Data) {
        let tbs = try tbsCertificate(certificate)
        var index = 0
        if tbs.children[index].tag == 0xA0 {
            index += 1
        }
        let serial = tbs.children[index].raw
        index += 2
        let issuer = tbs.children[index].raw
        return (issuer, serial)
    }

    static func issuer(_ certificate: Data) throws -> Data {
        try issuerAndSerial(certificate).issuer
    }

    static func subject(_ certificate: Data) throws -> Data {
        let tbs = try tbsCertificate(certificate)
        var index = 0
        if tbs.children[index].tag == 0xA0 {
            index += 1
        }
        index += 4
        return tbs.children[index].raw
    }

    static func matchingIntermediates(leaf: Data, pool: [Data]) -> [Data] {
        guard var wanted = try? issuer(leaf) else { return [] }
        var remaining = pool
        var chain: [Data] = []
        while let index = remaining.firstIndex(where: { (try? subject($0)) == wanted }) {
            let next = remaining.remove(at: index)
            chain.append(next)
            guard let parent = try? issuer(next), parent != wanted else { break }
            wanted = parent
        }
        return chain
    }

    private static func tbsCertificate(_ certificate: Data) throws -> DERNode {
        let node = try DER.parse(certificate)
        guard node.tag == 0x30, let tbs = node.children.first, !tbs.children.isEmpty else {
            throw LiQianError.crypto("无法读取证书结构")
        }
        return tbs
    }
}

public protocol RSAKeySigning {
    var modulusBytes: Int { get }
    func signSHA256PKCS1(message: Data) throws -> Data
    func publicKeyPKCS1() throws -> Data
}

public enum CertificationRequestBuilder {
    public static func der(commonName: String, key: RSAKeySigning) throws -> Data {
        let publicKey = try key.publicKeyPKCS1()
        let info = ASN1.sequence([
            ASN1.integer(Data([0])),
            ASN1.sequence([ASN1.commonName(commonName)]),
            subjectPublicKeyInfo(publicKey),
            Data([0xA0, 0x00]),
        ])
        let signature = try key.signSHA256PKCS1(message: info)
        guard signature.count == key.modulusBytes else {
            throw LiQianError.crypto("证书请求的签名长度与密钥不一致")
        }
        return ASN1.sequence([
            info,
            ASN1.sha256WithRSAAlgorithm(),
            ASN1.bitString(signature),
        ])
    }

    public static func pem(commonName: String, key: RSAKeySigning) throws -> String {
        let body = try der(commonName: commonName, key: key).base64EncodedString()
        var lines: [String] = []
        var index = body.startIndex
        while index < body.endIndex {
            let next = body.index(index, offsetBy: 64, limitedBy: body.endIndex) ?? body.endIndex
            lines.append(String(body[index..<next]))
            index = next
        }
        return "-----BEGIN CERTIFICATE REQUEST-----\n\(lines.joined(separator: "\n"))\n-----END CERTIFICATE REQUEST-----\n"
    }
}

enum PairingCertificateBuilder {
    static func selfSigned(
        commonName: String,
        key: RSAKeySigning,
        isCA: Bool,
        serial: Data,
        notBefore: Date,
        notAfter: Date
    ) throws -> Data {
        let publicKey = try key.publicKeyPKCS1()
        let name = ASN1.sequence([ASN1.commonName(commonName)])
        return try certificate(
            issuer: name,
            subject: name,
            publicKey: publicKey,
            signer: key,
            isCA: isCA,
            serial: serial,
            notBefore: notBefore,
            notAfter: notAfter
        )
    }

    static func issued(
        subjectCommonName: String,
        subjectKey: RSAKeySigning,
        issuerCommonName: String,
        issuerKey: RSAKeySigning,
        serial: Data,
        notBefore: Date,
        notAfter: Date
    ) throws -> Data {
        try certificate(
            issuer: ASN1.sequence([ASN1.commonName(issuerCommonName)]),
            subject: ASN1.sequence([ASN1.commonName(subjectCommonName)]),
            publicKey: try subjectKey.publicKeyPKCS1(),
            signer: issuerKey,
            isCA: false,
            serial: serial,
            notBefore: notBefore,
            notAfter: notAfter
        )
    }

    private static func certificate(
        issuer: Data,
        subject: Data,
        publicKey: Data,
        signer: RSAKeySigning,
        isCA: Bool,
        serial: Data,
        notBefore: Date,
        notAfter: Date
    ) throws -> Data {
        let basic = ASN1.sequence(isCA ? [ASN1.boolean(true)] : [])
        let basicExtension = ASN1.sequence([
            ASN1.oid(ASN1.oidBasicConstraints),
            ASN1.boolean(true),
            ASN1.octetString(basic),
        ])
        let usageByte: UInt8 = isCA ? 0x06 : 0x80
        let usageExtension = ASN1.sequence([
            ASN1.oid(ASN1.oidKeyUsage),
            ASN1.boolean(true),
            ASN1.octetString(ASN1.bitString(Data([usageByte]))),
        ])
        let ski = ASN1.sequence([
            ASN1.oid(ASN1.oidSubjectKeyIdentifier),
            ASN1.octetString(ASN1.octetString(Digests.sha1(publicKey))),
        ])
        let extensions = ASN1.tlv(0xA3, ASN1.sequence([basicExtension, usageExtension, ski]))
        let tbs = ASN1.sequence([
            ASN1.tlv(0xA0, ASN1.integer(Data([2]))),
            ASN1.integer(serial),
            ASN1.sha256WithRSAAlgorithm(),
            issuer,
            ASN1.sequence([
                ASN1.utcTime(ASN1.utcTime(from: notBefore)),
                ASN1.utcTime(ASN1.utcTime(from: notAfter)),
            ]),
            subject,
            subjectPublicKeyInfo(publicKey),
            extensions,
        ])
        let signature = try signer.signSHA256PKCS1(message: tbs)
        return ASN1.sequence([
            tbs,
            ASN1.sha256WithRSAAlgorithm(),
            ASN1.bitString(signature),
        ])
    }
}

func subjectPublicKeyInfo(_ pkcs1: Data) -> Data {
    ASN1.sequence([
        ASN1.rsaAlgorithm(),
        ASN1.bitString(pkcs1),
    ])
}

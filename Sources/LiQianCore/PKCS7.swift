import Foundation

public enum CertificateChain {
    public static func intermediates(for leaf: Data, in pool: [Data]) -> [Data] {
        CertificateFields.matchingIntermediates(leaf: leaf, pool: pool)
    }
}

enum PKCS7 {
    static func signDetached(
        content: Data,
        leafCertificate: Data,
        intermediates: [Data],
        key: RSAKeySigning,
        signingTime: Date
    ) throws -> Data {
        let names = try CertificateFields.issuerAndSerial(leafCertificate)
        let digest = Digests.sha256(content)
        let attributes = authenticatedAttributes(digest: digest, signingTime: signingTime)
        let signature = try key.signSHA256PKCS1(message: attributes)
        guard signature.count == key.modulusBytes else {
            throw LiQianError.crypto("代码签名的 RSA 长度应为 \(key.modulusBytes) 字节，实际是 \(signature.count) 字节")
        }
        var implicitAttributes = attributes
        implicitAttributes[implicitAttributes.startIndex] = 0xA0

        let signerInfo = ASN1.sequence([
            ASN1.integer(Data([1])),
            ASN1.sequence([names.issuer, names.serial]),
            ASN1.sha256Algorithm(),
            implicitAttributes,
            ASN1.sha256WithRSAAlgorithm(),
            ASN1.octetString(signature),
        ])
        let certificates = ASN1.tlv(0xA0, Data(certificateSet(leaf: leafCertificate, intermediates: intermediates).joined()))
        let signedData = ASN1.sequence([
            ASN1.integer(Data([1])),
            ASN1.set([ASN1.sha256Algorithm()]),
            ASN1.sequence([ASN1.oid(ASN1.oidData)]),
            certificates,
            ASN1.set([signerInfo]),
        ])
        return ASN1.sequence([
            ASN1.oid(ASN1.oidSignedData),
            ASN1.tlv(0xA0, signedData),
        ])
    }

    static func predictedSize(
        leafCertificate: Data,
        intermediates: [Data],
        modulusBytes: Int,
        signingTime: Date
    ) throws -> Int {
        try signDetached(
            content: Data([0]),
            leafCertificate: leafCertificate,
            intermediates: intermediates,
            key: PlaceholderKey(modulusBytes: modulusBytes),
            signingTime: signingTime
        ).count
    }

    private static func authenticatedAttributes(digest: Data, signingTime: Date) -> Data {
        let contentType = attribute(oid: ASN1.oidContentType, value: ASN1.oid(ASN1.oidData))
        let messageDigest = attribute(oid: ASN1.oidMessageDigest, value: ASN1.octetString(digest))
        let time = attribute(oid: ASN1.oidSigningTime, value: ASN1.utcTime(ASN1.utcTime(from: signingTime)))
        return ASN1.set([contentType, messageDigest, time])
    }

    private static func attribute(oid: [UInt8], value: Data) -> Data {
        ASN1.sequence([
            ASN1.oid(oid),
            ASN1.set([value]),
        ])
    }

    private static func certificateSet(leaf: Data, intermediates: [Data]) -> [Data] {
        var certs = [leaf]
        certs.append(contentsOf: CertificateFields.matchingIntermediates(leaf: leaf, pool: intermediates))
        return certs.sorted { $0.lexicographicallyPrecedes($1) }
    }
}

private struct PlaceholderKey: RSAKeySigning {
    let modulusBytes: Int

    func signSHA256PKCS1(message: Data) throws -> Data {
        Data(repeating: 0x01, count: modulusBytes)
    }

    func publicKeyPKCS1() throws -> Data {
        Data()
    }
}

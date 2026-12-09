import XCTest
@testable import LiQianCore

final class LiQianCoreTests: XCTestCase {
    func testSHA256MatchesKnownVectors() {
        XCTAssertEqual(Digests.hex(Digests.sha256(Data())), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(Digests.hex(Digests.sha256(Data("abc".utf8))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    func testSHA1MatchesKnownVector() {
        XCTAssertEqual(Digests.hex(Digests.sha1(Data("abc".utf8))), "a9993e364706816aba3e25717850c26c9cd0d89d")
    }

    func testZipRoundTrip() throws {
        let original = [
            ZipEntry(path: "Payload/Demo.app/Info.plist", data: Data("plist".utf8)),
            ZipEntry(path: "Payload/Demo.app/Demo", data: Data(repeating: 0xAB, count: 50)),
        ]
        let archive = try ZipArchive.archive(original)
        let extracted = try ZipArchive.extract(archive)
        XCTAssertEqual(extracted.map(\.path), original.map(\.path))
        XCTAssertEqual(extracted.map(\.data), original.map(\.data))
    }

    func testRedactorHidesPasswordCodeAndPrivateKey() {
        let raw = #"{"password":"s3cret-value","securityCode":{"code":"123456"},"myacinfo":"TOKEN"} password=s3cret-value cookie: a=b"#
        let redacted = LogRedactor.redact(raw)
        XCTAssertFalse(redacted.contains("s3cret-value"))
        XCTAssertFalse(redacted.contains("123456"))
        XCTAssertFalse(redacted.contains("TOKEN"))
        let key = "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----"
        XCTAssertFalse(LogRedactor.redact(key).contains("ABC"))
        XCTAssertEqual(String(describing: SecretString("s3cret-value")), "••••")
    }

    func testInstallPolicySplitsAtIOS27() {
        XCTAssertEqual(InstallPathPolicy.mode(forMajorVersion: 27), .selfPair)
        XCTAssertEqual(InstallPathPolicy.mode(forMajorVersion: 26), .importedPairingFile)
        XCTAssertEqual(InstallPathPolicy.mode(forMajorVersion: 18), .importedPairingFile)
        XCTAssertTrue(InstallPathPolicy.summary(major: 27, minor: 0).contains("自己配对"))
        XCTAssertTrue(InstallPathPolicy.summary(major: 18, minor: 4).contains("配对文件"))
        XCTAssertTrue(InstallPathPolicy.requirements.joined().contains("LocalDevVPN"))
        XCTAssertTrue(InstallPathPolicy.requirements.joined().contains("开发者模式"))
    }

    func testTunnelAddressStaysOnDevice() {
        XCTAssertTrue(TunnelAddress.isAllowed("10.7.0.1"))
        XCTAssertTrue(TunnelAddress.isAllowed("127.0.0.1"))
        XCTAssertTrue(TunnelAddress.isAllowed("192.168.1.20"))
        XCTAssertFalse(TunnelAddress.isAllowed("1.2.3.4"))
        XCTAssertFalse(TunnelAddress.isAllowed("apple.com"))
    }

    func testAppleRequestsStayOnAppleHosts() throws {
        try AppleEndpoints.requireApple(URL(string: "https://idmsa.apple.com/appleauth/auth/signin")!)
        XCTAssertThrowsError(try AppleEndpoints.requireApple(URL(string: "https://example.com/login")!))
    }

    func testPersonalTeamSkipsEnterprise() throws {
        let json = #"{"resultCode":0,"teams":[{"teamId":"ENT001","name":"Corp","type":"In-House"},{"teamId":"PER001","name":"Me","type":"Individual"}]}"#.data(using: .utf8)!
        let chosen = try DeveloperPortal.choosePersonal(DeveloperPortal.teams(from: json))
        XCTAssertEqual(chosen.teamID, "PER001")
        XCTAssertEqual(DeveloperPortal.iOSDevelopmentCertificateType, "5QPB9NHCEI")
        XCTAssertEqual(DeveloperPortal.developmentDistribution, "limited")
    }

    func testHashcashMeetsDifficulty() throws {
        let token = try Hashcash.mint(bits: 8, challenge: "unit", date: Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertTrue(token.hasPrefix("1:8:"))
        XCTAssertGreaterThanOrEqual(Hashcash.leadingZeroBits(Digests.sha1(Data(token.utf8))), 8)
    }

    func testLockdownPortSwapAndFrames() throws {
        XCTAssertEqual(LockdownCodec.tcpPort(fromLockdownValue: 32498), 62078)
        let frame = try LockdownCodec.frame(["Request": "QueryType", "Label": "LiQian"])
        let decoded = try XCTUnwrap(LockdownCodec.takeFrame(frame))
        XCTAssertEqual(decoded.plist["Request"] as? String, "QueryType")
        XCTAssertTrue(decoded.rest.isEmpty)
    }

    func testAFCPacketRoundTrip() throws {
        let packet = AFCCodec.openFile("/PublicStaging/app.ipa", number: 7)
        let encoded = AFCCodec.encode(packet)
        let decoded = try XCTUnwrap(AFCCodec.decode(encoded)?.0)
        XCTAssertEqual(decoded.operation, AFCCodec.fileOpen)
        XCTAssertEqual(decoded.number, 7)
        XCTAssertTrue(decoded.payload.contains(0))
    }

    func testPairingDescriptionDoesNotLeakPrivateKey() throws {
        let record = PairingRecord(
            hostID: "HOST-12345678",
            systemBUID: "BUID",
            hostCertificate: Data([1]),
            rootCertificate: Data([2]),
            deviceCertificate: Data([3]),
            hostPrivateKey: Data("super-secret-host-key".utf8),
            rootPrivateKey: Data("super-secret-root-key".utf8),
            escrowBag: Data([4])
        )
        XCTAssertFalse(String(describing: record).contains("super-secret"))
        let parsed = try PairingRecord.parse(record.plist())
        XCTAssertEqual(parsed.hostID, "HOST-12345678")
        XCTAssertEqual(parsed.hostPrivateKey, record.hostPrivateKey)
    }

    func testCertificateRequestIsPEM() throws {
        let pem = try CertificationRequestBuilder.pem(commonName: "LiQian", key: FakeRSA())
        XCTAssertTrue(pem.contains("BEGIN CERTIFICATE REQUEST"))
        XCTAssertFalse(pem.contains("PRIVATE"))
    }

    func testEncryptedBinaryIsRefused() throws {
        var binary = makeMachO()
        let headerEnd = 32 + Int(binary.u32LE(20))
        binary.setU32LE(16, binary.u32LE(16) + 1)
        binary.setU32LE(20, binary.u32LE(20) + 24)
        binary.setU32LE(headerEnd, 0x2C)
        binary.setU32LE(headerEnd + 4, 24)
        binary.setU32LE(headerEnd + 16, 1)
        XCTAssertTrue(MachOSigner.isEncrypted(binary))
        XCTAssertThrowsError(try sign(binary)) { error in
            XCTAssertEqual(error as? LiQianError, .encryptedBinary)
        }
    }

    func testSignsIPAAndPageHashesMatch() throws {
        let certificate = try Data(contentsOf: fixture("AppleWWDRCAG3.cer"))
        let binary = makeMachO()
        let info = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "com.example.app",
            "CFBundleExecutable": "Example",
            "CFBundleName": "Example",
        ], format: .xml, options: 0)
        let profile = try PropertyListSerialization.data(fromPropertyList: [
            "Name": "iOS Team Provisioning Profile",
            "TeamIdentifier": ["ABCDE12345"],
            "ProvisionedDevices": ["00008020-001A"],
            "DeveloperCertificates": [certificate],
            "Entitlements": [
                "application-identifier": "ABCDE12345.com.example.app",
                "com.apple.developer.team-identifier": "ABCDE12345",
            ],
        ], format: .xml, options: 0)
        let ipa = try ZipArchive.archive([
            ZipEntry(path: "Payload/Example.app/Info.plist", data: info),
            ZipEntry(path: "Payload/Example.app/Example", data: binary),
            ZipEntry(path: "Payload/Example.app/readme.txt", data: Data("hello".utf8)),
        ])
        let metadata = try IPASigner.read(ipa)
        XCTAssertEqual(metadata.bundleIdentifier, "com.example.app")
        XCTAssertFalse(metadata.encrypted)
        let signed = try IPASigner.sign(
            ipa,
            material: SignMaterial(
                teamID: "ABCDE12345",
                leafCertificate: certificate,
                intermediates: [certificate],
                provisioningProfile: profile,
                signingTime: Date(timeIntervalSince1970: 1_700_000_000)
            ),
            key: FakeRSA()
        )
        XCTAssertFalse(signed.cdhashHex.isEmpty)
        XCTAssertEqual(signed.bundleIdentifier, "com.example.app")
        let entries = try ZipArchive.extract(signed.data)
        let executable = try XCTUnwrap(entries.first { $0.path == "Payload/Example.app/Example" }?.data)
        let inspection = try XCTUnwrap(MachOSigner.inspect(executable))
        XCTAssertTrue(inspection.codePagesMatch)
        XCTAssertEqual(inspection.identifier, "com.example.app")
        XCTAssertEqual(inspection.teamID, "ABCDE12345")
        XCTAssertTrue(entries.contains { $0.path == "Payload/Example.app/embedded.mobileprovision" })
        XCTAssertTrue(entries.contains { $0.path == "Payload/Example.app/_CodeSignature/CodeResources" })
        XCTAssertFalse(MachOSigner.isEncrypted(executable))
    }

    func testEnterpriseProfileIsRefused() throws {
        let certificate = try Data(contentsOf: fixture("AppleWWDRCAG3.cer"))
        let profile = try PropertyListSerialization.data(fromPropertyList: [
            "Name": "In House",
            "TeamIdentifier": ["ABCDE12345"],
            "ProvisionsAllDevices": true,
            "Entitlements": ["application-identifier": "ABCDE12345.com.example.app"],
            "DeveloperCertificates": [certificate],
        ], format: .xml, options: 0)
        let info = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "com.example.app",
            "CFBundleExecutable": "Example",
        ], format: .xml, options: 0)
        let ipa = try ZipArchive.archive([
            ZipEntry(path: "Payload/Example.app/Info.plist", data: info),
            ZipEntry(path: "Payload/Example.app/Example", data: makeMachO()),
        ])
        XCTAssertThrowsError(try IPASigner.sign(
            ipa,
            material: SignMaterial(teamID: "ABCDE12345", leafCertificate: certificate, intermediates: [], provisioningProfile: profile),
            key: FakeRSA()
        )) { error in
            XCTAssertEqual(error as? LiQianError, .enterpriseNotAllowed)
        }
    }

    private func sign(_ binary: Data) throws -> SignedMachO {
        let certificate = try Data(contentsOf: fixture("AppleWWDRCAG3.cer"))
        return try MachOSigner.sign(
            binary,
            request: MachOSignRequest(
                identifier: "com.example.app",
                teamID: "ABCDE12345",
                infoPlist: Data("info".utf8),
                codeResources: Data("resources".utf8),
                entitlements: ["application-identifier": "ABCDE12345.com.example.app"],
                leafCertificate: certificate,
                intermediates: [],
                mainExecutable: true,
                signingTime: Date(timeIntervalSince1970: 1_700_000_000)
            ),
            key: FakeRSA()
        )
    }

    private func fixture(_ name: String) -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
            .appendingPathComponent(name)
    }

    private func makeMachO() -> Data {
        var data = Data(count: 4096)
        data.setU32LE(0, 0xFEEDFACF)
        data.setU32LE(4, 0x0100000C)
        data.setU32LE(8, 0)
        data.setU32LE(12, 2)
        data.setU32LE(16, 3)
        data.setU32LE(20, 160)
        data.setU32LE(24, 0)
        data.setU32LE(28, 0)
        writeSegment(&data, at: 32, name: "__TEXT", vmaddr: 0x100000000, fileoff: 0, filesize: 4096)
        writeSegment(&data, at: 104, name: "__LINKEDIT", vmaddr: 0x100004000, fileoff: 4096, filesize: 0)
        data.setU32LE(176, 0x1D)
        data.setU32LE(180, 16)
        data.setU32LE(184, 4096)
        data.setU32LE(188, 0)
        for index in 192..<4096 {
            data[index] = 0xA5
        }
        return data
    }

    private func writeSegment(_ data: inout Data, at offset: Int, name: String, vmaddr: UInt64, fileoff: UInt64, filesize: UInt64) {
        data.setU32LE(offset, 0x19)
        data.setU32LE(offset + 4, 72)
        var nameBytes = Data(name.utf8)
        nameBytes.append(Data(count: 16 - nameBytes.count))
        data.replaceSubrange((offset + 8)..<(offset + 24), with: nameBytes)
        data.setU64LE(offset + 24, vmaddr)
        data.setU64LE(offset + 32, filesize == 0 ? 0 : 0x4000)
        data.setU64LE(offset + 40, fileoff)
        data.setU64LE(offset + 48, filesize)
        data.setU32LE(offset + 56, 5)
        data.setU32LE(offset + 60, 5)
        data.setU32LE(offset + 64, 0)
        data.setU32LE(offset + 68, 0)
    }

    func testPBKDF2AndHMAC() {
        let one = SRP.pbkdf2SHA256(password: Data("password".utf8), salt: Data("salt".utf8), iterations: 1, length: 32)
        XCTAssertEqual(Digests.hex(one), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        let two = SRP.pbkdf2SHA256(password: Data("password".utf8), salt: Data("salt".utf8), iterations: 2, length: 32)
        XCTAssertEqual(Digests.hex(two), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
        XCTAssertEqual(Digests.hex(SRP.hmacSHA256(key: Data(), message: Data())), "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad")
        let fo = SRP.derivedKey(password: "secret", salt: Data([1, 2, 3, 4]), iterations: 1, protocolName: "s2k_fo")
        XCTAssertEqual(fo.count, 32)
        XCTAssertNotEqual(fo, SRP.derivedKey(password: "secret", salt: Data([1, 2, 3, 4]), iterations: 1, protocolName: "s2k"))
    }

    func testModularArithmeticAndSRPAgreement() throws {
        XCTAssertEqual((BigUInt(UInt32(100)) % BigUInt(UInt32(7))).limbs, [2])
        XCTAssertEqual(BigUInt(UInt32(2)).modPow(BigUInt(UInt32(10)), modulo: BigUInt(UInt32(1000))).limbs, [24])
        XCTAssertEqual(SRP.Group.rfc5054_2048.length, 256)
        XCTAssertEqual(SRP.Group.rfc5054_2048.generator.modPow(BigUInt(UInt32(1)), modulo: SRP.Group.rfc5054_2048.modulus).limbs, [2])

        let group = SRP.Group.test31
        let salt = Data([9, 8, 7, 6])
        let derived = SRP.derivedKey(password: "pw", salt: salt, iterations: 2, protocolName: "s2k")
        let client = SRP.Client(group: group, privateExponent: Data([3, 1, 4, 1]))
        let server = try TestSRPServer(group: group, username: "user@apple.com", salt: salt, derived: derived, privateExponent: Data([2, 7, 1, 8]))
        let proof = try client.prove(username: "user@apple.com", salt: salt, serverPublic: server.publicValue, derivedKey: derived)
        let checked = try server.accept(clientPublic: proof.clientPublic, m1: proof.m1)
        XCTAssertEqual(checked.sessionKey, proof.sessionKey)
        XCTAssertEqual(checked.m2, SRP.Client.expectedServerProof(clientPublic: proof.clientPublic, m1: proof.m1, sessionKey: proof.sessionKey))
    }

    func testHTMLErrorIsNotShownVerbatim() {
        let page = "<html><head><title>503 Service Temporarily Unavailable</title></head><body><h1>503 Service Temporarily Unavailable</h1><center>Apple</center></body></html>"
        let message = AppleResponseText.message(status: 503, body: page)
        XCTAssertFalse(message.contains("<html"))
        XCTAssertFalse(message.contains("ancestorOrigins"))
        XCTAssertTrue(message.contains("503"))
        XCTAssertTrue(AppleEndpoints.hosts.contains("gsa.apple.com"))
        XCTAssertEqual(GrandSlamMessage.endpoint.host, "gsa.apple.com")
        XCTAssertFalse(GrandSlamMessage.endpoint.absoluteString.contains("appleauth/auth/signin"))
    }
}

private struct TestSRPServer {
    let group: SRP.Group
    let username: String
    let salt: Data
    let derived: Data
    let secret: BigUInt
    let publicValue: Data

    init(group: SRP.Group, username: String, salt: Data, derived: Data, privateExponent: Data) throws {
        self.group = group
        self.username = username
        self.salt = salt
        self.derived = derived
        secret = BigUInt(bigEndian: privateExponent)
        let length = group.length
        let N = group.modulus
        let g = group.generator
        let x = BigUInt(bigEndian: derived)
        let v = g.modPow(x, modulo: N)
        let k = BigUInt(bigEndian: Digests.sha256(concatTest(N.bigEndianPadded(length), g.bigEndianPadded(length))))
        let gb = g.modPow(secret, modulo: N)
        let B = (k.multiplied(by: v) + gb) % N
        publicValue = B.bigEndianPadded(length)
    }

    func accept(clientPublic: Data, m1: Data) throws -> (sessionKey: Data, m2: Data) {
        let length = group.length
        let N = group.modulus
        let g = group.generator
        let A = BigUInt(bigEndian: clientPublic)
        let B = BigUInt(bigEndian: publicValue)
        let u = BigUInt(bigEndian: Digests.sha256(concatTest(A.bigEndianPadded(length), B.bigEndianPadded(length))))
        let x = BigUInt(bigEndian: derived)
        let v = g.modPow(x, modulo: N)
        let vu = v.modPow(u, modulo: N)
        let base = A.multiplied(by: vu) % N
        let S = base.modPow(secret, modulo: N)
        let sessionKey = Digests.sha256(S.bigEndianPadded(length))
        let expected = SRP.Client.m1(username: username, salt: salt, clientPublic: A.bigEndianPadded(length), serverPublic: B.bigEndianPadded(length), sessionKey: sessionKey, group: group)
        if expected != m1 {
            throw LiQianError.crypto("M1")
        }
        let m2 = SRP.Client.expectedServerProof(clientPublic: A.bigEndianPadded(length), m1: m1, sessionKey: sessionKey)
        return (sessionKey, m2)
    }
}

private func concatTest(_ left: Data, _ right: Data) -> Data {
    var data = left
    data.append(right)
    return data
}

private struct FakeRSA: RSAKeySigning {
    var modulusBytes: Int { 256 }

    func signSHA256PKCS1(message: Data) throws -> Data {
        Data(repeating: 0x11, count: modulusBytes)
    }

    func publicKeyPKCS1() throws -> Data {
        Data([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
    }
}

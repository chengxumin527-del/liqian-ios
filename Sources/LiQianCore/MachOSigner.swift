import Foundation

public struct SignatureInspection: Equatable {
    public var identifier: String
    public var teamID: String
    public var cdhashHex: String
    public var codePagesMatch: Bool
    public var superblobSize: Int
}

public struct SignedMachO {
    public var data: Data
    public var codeDirectory: Data

    public var cdhash: Data {
        Data(Digests.sha256(codeDirectory).prefix(20))
    }
}

struct MachOSignRequest {
    var identifier: String
    var teamID: String
    var infoPlist: Data?
    var codeResources: Data?
    var entitlements: [String: Any]
    var leafCertificate: Data
    var intermediates: [Data]
    var mainExecutable: Bool
    var signingTime: Date
}

enum MachOSigner {
    static func sign(_ binary: Data, request: MachOSignRequest, key: RSAKeySigning) throws -> SignedMachO {
        if binary.count >= 4, binary.u32BE(0) == 0xCAFEBABE {
            return try signFat(binary, request: request, key: key)
        }
        return try signThin(binary, request: request, key: key)
    }

    static func inspect(_ binary: Data) -> SignatureInspection? {
        let slice: Data
        if binary.count >= 4, binary.u32BE(0) == 0xCAFEBABE {
            guard let arm = fatSlices(binary).first(where: { $0.cpuType == 0x0100000C }) ?? fatSlices(binary).first else {
                return nil
            }
            slice = binary.subdata(in: arm.offset..<(arm.offset + arm.size))
        } else {
            slice = binary
        }
        guard slice.count >= 32, slice.u32LE(0) == 0xFEEDFACF else { return nil }
        guard let command = findCommand(slice, 0x1D) else { return nil }
        let dataoff = Int(slice.u32LE(command + 8))
        let datasize = Int(slice.u32LE(command + 12))
        guard dataoff > 0, dataoff + datasize <= slice.count else { return nil }
        let superblob = slice.subdata(in: dataoff..<(dataoff + datasize))
        guard let codeDirectory = blob(in: superblob, type: 0) else { return nil }
        guard codeDirectory.count >= 88, codeDirectory.u32BE(0) == 0xFADE0C02 else { return nil }
        let identOffset = Int(codeDirectory.u32BE(20))
        let teamOffset = Int(codeDirectory.u32BE(48))
        let nSpecial = Int(codeDirectory.u32BE(24))
        let nCode = Int(codeDirectory.u32BE(28))
        let hashOffset = Int(codeDirectory.u32BE(16))
        let hashSize = Int(codeDirectory[codeDirectory.startIndex + 36])
        guard hashSize == 32, hashOffset + nCode * hashSize <= codeDirectory.count else { return nil }
        let identifier = cString(codeDirectory, at: identOffset)
        let team = cString(codeDirectory, at: teamOffset)
        var matches = true
        let page = 4096
        for index in 0..<nCode {
            let start = index * page
            let end = min(start + page, dataoff)
            guard end >= start else {
                matches = false
                break
            }
            let hashed = Digests.sha256(slice.subdata(in: start..<end))
            let slot = codeDirectory.subdata(in: (hashOffset + index * hashSize)..<(hashOffset + (index + 1) * hashSize))
            if hashed != slot {
                matches = false
                break
            }
        }
        _ = nSpecial
        return SignatureInspection(
            identifier: identifier,
            teamID: team,
            cdhashHex: Digests.hex(Data(Digests.sha256(codeDirectory).prefix(20))),
            codePagesMatch: matches,
            superblobSize: datasize
        )
    }

    static func entitlementKeys(_ binary: Data) -> [String] {
        let slice = primarySlice(binary)
        guard let command = findCommand(slice, 0x1D) else { return [] }
        let dataoff = Int(slice.u32LE(command + 8))
        let datasize = Int(slice.u32LE(command + 12))
        guard dataoff >= 0, datasize > 8, dataoff + datasize <= slice.count else { return [] }
        guard let blob = blob(in: slice.subdata(in: dataoff..<(dataoff + datasize)), type: 5), blob.count > 8 else {
            return []
        }
        let xml = blob.subdata(in: 8..<blob.count)
        guard let plist = try? PropertyListSerialization.propertyList(from: xml, options: [], format: nil) as? [String: Any] else {
            return []
        }
        return Array(plist.keys)
    }

    private static func primarySlice(_ binary: Data) -> Data {
        if binary.count >= 4, binary.u32BE(0) == 0xCAFEBABE {
            guard let arm = fatSlices(binary).first(where: { $0.cpuType == 0x0100000C }) ?? fatSlices(binary).first else {
                return binary
            }
            return binary.subdata(in: arm.offset..<(arm.offset + arm.size))
        }
        return binary
    }

    static func isEncrypted(_ binary: Data) -> Bool {
        if binary.count >= 4, binary.u32BE(0) == 0xCAFEBABE {
            return fatSlices(binary).contains { slice in
                let piece = binary.subdata(in: slice.offset..<(slice.offset + slice.size))
                return cryptid(piece) != 0
            }
        }
        return cryptid(binary) != 0
    }

    private static func signFat(_ binary: Data, request: MachOSignRequest, key: RSAKeySigning) throws -> SignedMachO {
        let slices = fatSlices(binary)
        guard !slices.isEmpty else {
            throw LiQianError.unsupportedBinary("无法读取通用二进制（fat）的架构")
        }
        var signedSlices: [(FatSlice, Data)] = []
        var primary: SignedMachO?
        for slice in slices {
            let piece = binary.subdata(in: slice.offset..<(slice.offset + slice.size))
            let signed = try signThin(piece, request: request, key: key)
            var updated = slice
            updated.size = signed.data.count
            signedSlices.append((updated, signed.data))
            if slice.cpuType == 0x0100000C || primary == nil {
                primary = signed
            }
        }
        guard let primary else {
            throw LiQianError.unsupportedBinary("没有可签名的架构")
        }
        return SignedMachO(data: rebuildFat(signedSlices), codeDirectory: primary.codeDirectory)
    }

    private static func signThin(_ original: Data, request: MachOSignRequest, key: RSAKeySigning) throws -> SignedMachO {
        guard original.count >= 32, original.u32LE(0) == 0xFEEDFACF else {
            throw LiQianError.unsupportedBinary("只能签名 64 位 Mach-O，32 位可执行文件已不受支持")
        }
        if cryptid(original) != 0 {
            throw LiQianError.encryptedBinary
        }
        var binary = original
        let command = try ensureSignatureCommand(&binary)
        var codeLimit = Int(binary.u32LE(command + 8))
        if codeLimit <= 0 || codeLimit > binary.count {
            codeLimit = binary.count
            binary.setU32LE(command + 8, UInt32(codeLimit))
        }
        if binary.count > codeLimit {
            binary = Data(binary.prefix(codeLimit))
        }

        let requirements = RequirementBlob.make(identifier: request.identifier)
        let entitlementsBlob = try entitlementBlob(request)
        let derBlob = try derEntitlementBlob(request)
        var special: [Int: Data] = [-2: Digests.sha256(requirements)]
        if let info = request.infoPlist {
            special[-1] = Digests.sha256(info)
        }
        if let resources = request.codeResources {
            special[-3] = Digests.sha256(resources)
        }
        if let entitlementsBlob {
            special[-5] = Digests.sha256(entitlementsBlob)
        }
        if let derBlob {
            special[-7] = Digests.sha256(derBlob)
        }

        let exec = textSegment(binary)
        let slots = (codeLimit + 4095) / 4096
        let sampleCD = codeDirectory(
            request: request,
            codeLimit: codeLimit,
            special: special,
            codeHashes: Array(repeating: Data(count: 32), count: max(slots, 1)),
            exec: exec
        )
        var cmsSize = try PKCS7.predictedSize(
            leafCertificate: request.leafCertificate,
            intermediates: request.intermediates,
            modulusBytes: key.modulusBytes,
            signingTime: request.signingTime
        )
        var signatureSize = superblob(
            codeDirectory: sampleCD,
            requirements: requirements,
            entitlements: entitlementsBlob,
            derEntitlements: derBlob,
            cms: Data(count: cmsSize)
        ).count

        var signedCD = Data()
        for _ in 0..<3 {
            binary.setU32LE(command + 12, UInt32(signatureSize))
            updateLinkEdit(&binary, codeLimit: codeLimit, signatureSize: signatureSize)
            let hashes = pageHashes(binary, codeLimit: codeLimit)
            signedCD = codeDirectory(
                request: request,
                codeLimit: codeLimit,
                special: special,
                codeHashes: hashes,
                exec: exec
            )
            let cms = try PKCS7.signDetached(
                content: signedCD,
                leafCertificate: request.leafCertificate,
                intermediates: request.intermediates,
                key: key,
                signingTime: request.signingTime
            )
            cmsSize = cms.count
            let blob = superblob(
                codeDirectory: signedCD,
                requirements: requirements,
                entitlements: entitlementsBlob,
                derEntitlements: derBlob,
                cms: cms
            )
            if blob.count == signatureSize {
                binary.append(blob)
                return SignedMachO(data: binary, codeDirectory: signedCD)
            }
            signatureSize = blob.count
        }
        throw LiQianError.crypto("代码签名块的大小无法收敛，已停止，没有写出未校验的签名")
    }

    private static func entitlementBlob(_ request: MachOSignRequest) throws -> Data? {
        guard request.mainExecutable, !request.entitlements.isEmpty else { return nil }
        let xml = try PropertyListSerialization.data(fromPropertyList: request.entitlements, format: .xml, options: 0)
        return wrapped(0xFADE7171, xml)
    }

    private static func derEntitlementBlob(_ request: MachOSignRequest) throws -> Data? {
        guard request.mainExecutable, !request.entitlements.isEmpty else { return nil }
        return wrapped(0xFADE7172, try DEREntitlements.encode(request.entitlements))
    }

    private static func pageHashes(_ binary: Data, codeLimit: Int) -> [Data] {
        var hashes: [Data] = []
        var offset = 0
        let limit = min(codeLimit, binary.count)
        if limit == 0 {
            return [Digests.sha256(Data())]
        }
        while offset < limit {
            let end = min(offset + 4096, limit)
            hashes.append(Digests.sha256(binary.subdata(in: offset..<end)))
            offset = end
        }
        return hashes
    }

    private static func codeDirectory(
        request: MachOSignRequest,
        codeLimit: Int,
        special: [Int: Data],
        codeHashes: [Data],
        exec: (base: UInt64, limit: UInt64, flags: UInt64)
    ) -> Data {
        let hashSize = 32
        let nSpecial = special.keys.map { abs($0) }.max() ?? 0
        let ident = BinaryText.cString(request.identifier)
        let team = BinaryText.cString(request.teamID)
        let header = 88
        let identOffset = header
        let teamOffset = identOffset + ident.count
        let hashOffset = teamOffset + team.count + nSpecial * hashSize
        let length = hashOffset + codeHashes.count * hashSize
        var blob = Data()
        blob.appendBE(UInt32(0xFADE0C02))
        blob.appendBE(UInt32(length))
        blob.appendBE(UInt32(0x20400))
        blob.appendBE(UInt32(0))
        blob.appendBE(UInt32(hashOffset))
        blob.appendBE(UInt32(identOffset))
        blob.appendBE(UInt32(nSpecial))
        blob.appendBE(UInt32(codeHashes.count))
        blob.appendBE(UInt32(codeLimit))
        blob.append(UInt8(hashSize))
        blob.append(2)
        blob.append(0)
        blob.append(12)
        blob.appendBE(UInt32(0))
        blob.appendBE(UInt32(0))
        blob.appendBE(UInt32(teamOffset))
        blob.appendBE(UInt32(0))
        blob.appendBE(UInt64(codeLimit))
        blob.appendBE(exec.base)
        blob.appendBE(exec.limit)
        blob.appendBE(request.mainExecutable ? UInt64(1) : exec.flags)
        precondition(blob.count == header)
        blob.append(ident)
        blob.append(team)
        if nSpecial > 0 {
            for slot in stride(from: -nSpecial, through: -1, by: 1) {
                blob.append(special[slot] ?? Data(count: hashSize))
            }
        }
        for hash in codeHashes {
            blob.append(hash)
        }
        return blob
    }

    private static func superblob(
        codeDirectory: Data,
        requirements: Data,
        entitlements: Data?,
        derEntitlements: Data?,
        cms: Data
    ) -> Data {
        var parts: [(UInt32, Data)] = [
            (0, codeDirectory),
            (2, requirements),
        ]
        if let entitlements {
            parts.append((5, entitlements))
        }
        if let derEntitlements {
            parts.append((7, derEntitlements))
        }
        parts.append((0x10000, wrapped(0xFADE0B01, cms)))
        var cursor = 12 + parts.count * 8
        var index = Data()
        var body = Data()
        for part in parts {
            let padding = (4 - (cursor % 4)) % 4
            body.append(Data(count: padding))
            cursor += padding
            index.appendBE(part.0)
            index.appendBE(UInt32(cursor))
            body.append(part.1)
            cursor += part.1.count
        }
        var out = Data()
        out.appendBE(UInt32(0xFADE0CC0))
        out.appendBE(UInt32(cursor))
        out.appendBE(UInt32(parts.count))
        out.append(index)
        out.append(body)
        return out
    }

    private static func wrapped(_ magic: UInt32, _ payload: Data) -> Data {
        var data = Data()
        data.appendBE(magic)
        data.appendBE(UInt32(8 + payload.count))
        data.append(payload)
        return data
    }

    private static func ensureSignatureCommand(_ binary: inout Data) throws -> Int {
        if let existing = findCommand(binary, 0x1D) {
            return existing
        }
        let sizeofcmds = Int(binary.u32LE(20))
        let headerEnd = 32 + sizeofcmds
        let limit = firstContentOffset(binary) ?? binary.count
        guard limit - headerEnd >= 16 else {
            throw LiQianError.unsupportedBinary("这个可执行文件的头部没有空位写入签名命令。它需要本来就带有代码签名槽，璃签不会为了腾出空间去搬移指令。")
        }
        let ncmds = binary.u32LE(16)
        binary.setU32LE(16, ncmds + 1)
        binary.setU32LE(20, UInt32(sizeofcmds + 16))
        binary.setU32LE(headerEnd, 0x1D)
        binary.setU32LE(headerEnd + 4, 16)
        binary.setU32LE(headerEnd + 8, UInt32(binary.count))
        binary.setU32LE(headerEnd + 12, 0)
        return headerEnd
    }

    private static func updateLinkEdit(_ binary: inout Data, codeLimit: Int, signatureSize: Int) {
        guard let command = findSegment(binary, "__LINKEDIT") else { return }
        let fileoff = binary.u64LE(command + 40)
        guard fileoff <= UInt64(codeLimit) else { return }
        let filesize = UInt64(codeLimit + signatureSize) - fileoff
        binary.setU64LE(command + 48, filesize)
        let vmsize = (filesize + 0x3FFF) & ~UInt64(0x3FFF)
        binary.setU64LE(command + 32, vmsize)
    }

    private static func textSegment(_ binary: Data) -> (base: UInt64, limit: UInt64, flags: UInt64) {
        guard let command = findSegment(binary, "__TEXT") else {
            return (0, UInt64(binary.count), 0)
        }
        return (binary.u64LE(command + 40), binary.u64LE(command + 48), 0)
    }

    private static func cryptid(_ binary: Data) -> UInt32 {
        guard binary.count >= 32, binary.u32LE(0) == 0xFEEDFACF else { return 0 }
        for command in commands(binary) {
            if command.cmd == 0x21 || command.cmd == 0x2C, command.cmdsize >= 20 {
                return binary.u32LE(command.offset + 16)
            }
        }
        return 0
    }

    private static func findCommand(_ binary: Data, _ cmd: UInt32) -> Int? {
        commands(binary).first { $0.cmd == cmd }?.offset
    }

    private static func findSegment(_ binary: Data, _ name: String) -> Int? {
        for command in commands(binary) where command.cmd == 0x19 && command.cmdsize >= 72 {
            if segmentName(binary, at: command.offset + 8) == name {
                return command.offset
            }
        }
        return nil
    }

    private static func firstContentOffset(_ binary: Data) -> Int? {
        let headerEnd = 32 + Int(binary.u32LE(20))
        var minimum: Int?
        for command in commands(binary) where command.cmd == 0x19 && command.cmdsize >= 72 {
            let fileoff = Int(binary.u64LE(command.offset + 40))
            if fileoff >= headerEnd {
                minimum = min(minimum ?? fileoff, fileoff)
            }
            let nsects = Int(binary.u32LE(command.offset + 64))
            for index in 0..<nsects {
                let section = command.offset + 72 + index * 80
                guard section + 52 <= binary.count else { continue }
                let offset = Int(binary.u32LE(section + 48))
                if offset >= headerEnd {
                    minimum = min(minimum ?? offset, offset)
                }
            }
        }
        return minimum
    }

    private struct Command {
        var cmd: UInt32
        var cmdsize: UInt32
        var offset: Int
    }

    private static func commands(_ binary: Data) -> [Command] {
        guard binary.count >= 32, binary.u32LE(0) == 0xFEEDFACF else { return [] }
        let ncmds = Int(binary.u32LE(16))
        var offset = 32
        var result: [Command] = []
        for _ in 0..<ncmds {
            guard offset + 8 <= binary.count else { break }
            let cmd = binary.u32LE(offset)
            let size = binary.u32LE(offset + 4)
            if size < 8 || offset + Int(size) > binary.count { break }
            result.append(Command(cmd: cmd, cmdsize: size, offset: offset))
            offset += Int(size)
        }
        return result
    }

    private static func segmentName(_ binary: Data, at offset: Int) -> String {
        let bytes = binary.subdata(in: offset..<(offset + 16))
        return String(data: Data(bytes.prefix { $0 != 0 }), encoding: .utf8) ?? ""
    }

    private static func cString(_ data: Data, at offset: Int) -> String {
        guard offset >= 0, offset < data.count else { return "" }
        var bytes: [UInt8] = []
        var cursor = offset
        while cursor < data.count, data[data.startIndex + cursor] != 0 {
            bytes.append(data[data.startIndex + cursor])
            cursor += 1
        }
        return String(bytes: bytes, encoding: .utf8) ?? ""
    }

    private static func blob(in superblob: Data, type: UInt32) -> Data? {
        guard superblob.count >= 12, superblob.u32BE(0) == 0xFADE0CC0 else { return nil }
        let count = Int(superblob.u32BE(8))
        guard 12 + count * 8 <= superblob.count else { return nil }
        for index in 0..<count {
            let base = 12 + index * 8
            if superblob.u32BE(base) == type {
                let offset = Int(superblob.u32BE(base + 4))
                guard offset + 8 <= superblob.count else { return nil }
                let length = Int(superblob.u32BE(offset + 4))
                guard offset + length <= superblob.count else { return nil }
                return superblob.subdata(in: offset..<(offset + length))
            }
        }
        return nil
    }

    private struct FatSlice {
        var cpuType: UInt32
        var cpuSubtype: UInt32
        var offset: Int
        var size: Int
        var align: UInt32
    }

    private static func fatSlices(_ binary: Data) -> [FatSlice] {
        guard binary.count >= 8, binary.u32BE(0) == 0xCAFEBABE else { return [] }
        let count = Int(binary.u32BE(4))
        var slices: [FatSlice] = []
        for index in 0..<count {
            let base = 8 + index * 20
            guard base + 20 <= binary.count else { break }
            let offset = Int(binary.u32BE(base + 8))
            let size = Int(binary.u32BE(base + 12))
            guard offset >= 0, size >= 0, offset + size <= binary.count else { continue }
            slices.append(FatSlice(
                cpuType: binary.u32BE(base),
                cpuSubtype: binary.u32BE(base + 4),
                offset: offset,
                size: size,
                align: binary.u32BE(base + 16)
            ))
        }
        return slices
    }

    private static func rebuildFat(_ slices: [(FatSlice, Data)]) -> Data {
        var offset = 8 + slices.count * 20
        var body = Data()
        var headers: [(FatSlice, Int)] = []
        for (slice, data) in slices {
            let align = max(Int(slice.align), 12)
            let mask = (1 << align) - 1
            let padded = (offset + mask) & ~mask
            if padded > offset {
                body.append(Data(count: padded - offset))
                offset = padded
            }
            headers.append((slice, offset))
            body.append(data)
            offset += data.count
        }
        var header = Data()
        header.appendBE(UInt32(0xCAFEBABE))
        header.appendBE(UInt32(slices.count))
        for (index, (slice, _)) in slices.enumerated() {
            header.appendBE(slice.cpuType)
            header.appendBE(slice.cpuSubtype)
            header.appendBE(UInt32(headers[index].1))
            header.appendBE(UInt32(slice.size))
            header.appendBE(slice.align)
        }
        header.append(body)
        return header
    }
}

enum RequirementBlob {
    static func make(identifier: String) -> Data {
        let ident = Array(identifier.utf8)
        var tokens = Data()
        tokens.appendBE(UInt32(6))
        tokens.appendBE(UInt32(2))
        tokens.appendBE(UInt32(ident.count))
        tokens.append(contentsOf: ident)
        while tokens.count % 4 != 0 {
            tokens.append(0)
        }
        tokens.appendBE(UInt32(15))
        var requirement = Data()
        requirement.appendBE(UInt32(0xFADE0C00))
        requirement.appendBE(UInt32(12 + tokens.count))
        requirement.appendBE(UInt32(1))
        requirement.append(tokens)

        var set = Data()
        set.appendBE(UInt32(0xFADE0C01))
        set.appendBE(UInt32(20 + requirement.count))
        set.appendBE(UInt32(1))
        set.appendBE(UInt32(3))
        set.appendBE(UInt32(20))
        set.append(requirement)
        return set
    }
}

enum DEREntitlements {
    static func encode(_ plist: [String: Any]) throws -> Data {
        var items: [Data] = []
        for key in plist.keys.sorted() {
            items.append(ASN1.sequence([
                ASN1.utf8(key),
                try encodeValue(plist[key] as Any),
            ]))
        }
        return ASN1.sequence(items)
    }

    private static func encodeValue(_ value: Any) throws -> Data {
        if let text = value as? String {
            return ASN1.utf8(text)
        }
        if let flag = value as? Bool {
            return ASN1.boolean(flag)
        }
        if let number = value as? Int {
            return ASN1.integer(magnitude(number))
        }
        if let list = value as? [Any] {
            return ASN1.sequence(try list.map { try encodeValue($0) })
        }
        if let dictionary = value as? [String: Any] {
            return try encode(dictionary)
        }
        if let data = value as? Data {
            return ASN1.octetString(data)
        }
        throw LiQianError.profile("描述文件里有璃签还不能编码的权限值")
    }

    private static func magnitude(_ value: Int) -> Data {
        if value <= 0 { return Data([0]) }
        var remaining = value
        var bytes: [UInt8] = []
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return Data(bytes)
    }
}

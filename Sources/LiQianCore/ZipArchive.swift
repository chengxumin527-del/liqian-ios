import CZLib
import Foundation

struct ZipEntry {
    var path: String
    var data: Data
}

enum ZipArchive {
    static func extract(_ archive: Data) throws -> [ZipEntry] {
        guard let eocd = findEndOfCentralDirectory(archive) else {
            throw LiQianError.invalidIPA("这不是一个有效的 IPA（ZIP）文件")
        }
        let count = Int(archive.u32LE(eocd + 10) & 0xFFFF)
        var cursor = Int(archive.u32LE(eocd + 16))
        var entries: [ZipEntry] = []
        entries.reserveCapacity(count)
        for _ in 0..<count {
            guard cursor + 46 <= archive.count, archive.u32LE(cursor) == 0x02014B50 else {
                throw LiQianError.invalidIPA("IPA 的中央目录损坏")
            }
            let method = archive.u32LE(cursor + 10) & 0xFFFF
            let compressedSize = Int(archive.u32LE(cursor + 20))
            let uncompressedSize = Int(archive.u32LE(cursor + 24))
            let nameLength = Int(archive.u32LE(cursor + 28) & 0xFFFF)
            let extraLength = Int(archive.u32LE(cursor + 30) & 0xFFFF)
            let commentLength = Int(archive.u32LE(cursor + 32) & 0xFFFF)
            let localOffset = Int(archive.u32LE(cursor + 42))
            let nameStart = cursor + 46
            let nameData = archive[archive.startIndex + nameStart..<archive.startIndex + nameStart + nameLength]
            guard let name = String(data: nameData, encoding: .utf8) else {
                throw LiQianError.invalidIPA("IPA 里有无法识别的文件名")
            }
            try rejectUnsafe(name)
            let data = try readLocal(
                archive: archive,
                localOffset: localOffset,
                method: method,
                compressedSize: compressedSize,
                uncompressedSize: uncompressedSize
            )
            if !name.hasSuffix("/") {
                entries.append(ZipEntry(path: name, data: data))
            }
            cursor = nameStart + nameLength + extraLength + commentLength
        }
        return entries
    }

    static func archive(_ entries: [ZipEntry]) throws -> Data {
        var local = Data()
        var central = Data()
        for entry in entries {
            try rejectUnsafe(entry.path)
            let name = Data(entry.path.utf8)
            let compressed: Data
            let method: UInt16
            if entry.data.isEmpty {
                compressed = Data()
                method = 0
            } else {
                compressed = try Zlib.deflateRaw(entry.data)
                method = 8
            }
            let crc = Zlib.checksum(entry.data)
            let offset = UInt32(local.count)
            local.appendLE(UInt32(0x04034B50))
            local.appendLE(UInt16(20))
            local.appendLE(UInt16(0x800))
            local.appendLE(method)
            local.appendLE(UInt16(0))
            local.appendLE(UInt16(0))
            local.appendLE(crc)
            local.appendLE(UInt32(compressed.count))
            local.appendLE(UInt32(entry.data.count))
            local.appendLE(UInt16(name.count))
            local.appendLE(UInt16(0))
            local.append(name)
            local.append(compressed)

            central.appendLE(UInt32(0x02014B50))
            central.appendLE(UInt16(20))
            central.appendLE(UInt16(20))
            central.appendLE(UInt16(0x800))
            central.appendLE(method)
            central.appendLE(UInt16(0))
            central.appendLE(UInt16(0))
            central.appendLE(crc)
            central.appendLE(UInt32(compressed.count))
            central.appendLE(UInt32(entry.data.count))
            central.appendLE(UInt16(name.count))
            central.appendLE(UInt16(0))
            central.appendLE(UInt16(0))
            central.appendLE(UInt16(0))
            central.appendLE(UInt16(0))
            central.appendLE(UInt32(0))
            central.appendLE(offset)
            central.append(name)
        }
        var output = local
        let centralOffset = UInt32(output.count)
        output.append(central)
        output.appendLE(UInt32(0x06054B50))
        output.appendLE(UInt16(0))
        output.appendLE(UInt16(0))
        output.appendLE(UInt16(entries.count))
        output.appendLE(UInt16(entries.count))
        output.appendLE(UInt32(central.count))
        output.appendLE(centralOffset)
        output.appendLE(UInt16(0))
        return output
    }

    private static func readLocal(
        archive: Data,
        localOffset: Int,
        method: UInt32,
        compressedSize: Int,
        uncompressedSize: Int
    ) throws -> Data {
        guard localOffset + 30 <= archive.count, archive.u32LE(localOffset) == 0x04034B50 else {
            throw LiQianError.invalidIPA("IPA 的本地文件头损坏")
        }
        let nameLength = Int(archive.u32LE(localOffset + 26) & 0xFFFF)
        let extraLength = Int(archive.u32LE(localOffset + 28) & 0xFFFF)
        let dataStart = localOffset + 30 + nameLength + extraLength
        guard dataStart + compressedSize <= archive.count else {
            throw LiQianError.invalidIPA("IPA 内容被截断")
        }
        let compressed = archive[archive.startIndex + dataStart..<archive.startIndex + dataStart + compressedSize]
        switch method {
        case 0:
            return Data(compressed)
        case 8:
            return try Zlib.inflateRaw(Data(compressed), expectedSize: uncompressedSize)
        default:
            throw LiQianError.invalidIPA("IPA 使用了不支持的压缩方式 \(method)")
        }
    }

    private static func findEndOfCentralDirectory(_ archive: Data) -> Int? {
        let minimum = 22
        guard archive.count >= minimum else { return nil }
        let window = min(archive.count, 66_000)
        var offset = archive.count - minimum
        let lower = archive.count - window
        while offset >= lower {
            if archive.u32LE(offset) == 0x06054B50 {
                return offset
            }
            if offset == 0 { break }
            offset -= 1
        }
        return nil
    }

    private static func rejectUnsafe(_ path: String) throws {
        if path.hasPrefix("/") || path.contains("../") || path == ".." || path.hasPrefix("..\\") {
            throw LiQianError.invalidIPA("IPA 包含不安全的路径")
        }
    }
}

enum Zlib {
    static func deflateRaw(_ input: Data) throws -> Data {
        try transform(input, inflate: false, expectedSize: nil)
    }

    static func inflateRaw(_ input: Data, expectedSize: Int) throws -> Data {
        try transform(input, inflate: true, expectedSize: expectedSize)
    }

    static func checksum(_ input: Data) -> UInt32 {
        input.withUnsafeBytes { raw in
            let base = raw.bindMemory(to: Bytef.self).baseAddress
            return UInt32(crc32(0, base, uInt(input.count)))
        }
    }

    private static func transform(_ input: Data, inflate isInflate: Bool, expectedSize: Int?) throws -> Data {
        var stream = z_stream()
        let window = Int32(-15)
        let status: Int32
        if isInflate {
            status = inflateInit2_(&stream, window, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
        } else {
            status = deflateInit2_(
                &stream,
                Z_DEFAULT_COMPRESSION,
                Z_DEFLATED,
                window,
                8,
                Z_DEFAULT_STRATEGY,
                ZLIB_VERSION,
                Int32(MemoryLayout<z_stream>.size)
            )
        }
        guard status == Z_OK else {
            throw LiQianError.invalidIPA("无法解压 IPA")
        }
        defer {
            if isInflate {
                inflateEnd(&stream)
            } else {
                deflateEnd(&stream)
            }
        }
        let inputBytes = [UInt8](input)
        var output = Data()
        if let expectedSize, expectedSize > 0 {
            output.reserveCapacity(expectedSize)
        }
        var inputOffset = 0
        var buffer = [UInt8](repeating: 0, count: 16_384)
        let capacity = buffer.count
        while true {
            let code: Int32 = buffer.withUnsafeMutableBytes { outputRaw in
                inputBytes.withUnsafeBytes { inputRaw in
                    let inputBase = inputRaw.bindMemory(to: Bytef.self).baseAddress
                    if inputOffset < inputBytes.count, let inputBase {
                        stream.next_in = UnsafeMutablePointer(mutating: inputBase).advanced(by: inputOffset)
                        stream.avail_in = uInt(inputBytes.count - inputOffset)
                    } else {
                        stream.next_in = nil
                        stream.avail_in = 0
                    }
                    stream.next_out = outputRaw.bindMemory(to: Bytef.self).baseAddress
                    stream.avail_out = uInt(capacity)
                    let flush: Int32 = stream.avail_in == 0 ? Z_FINISH : Z_NO_FLUSH
                    if isInflate {
                        return inflate(&stream, flush)
                    }
                    return deflate(&stream, flush)
                }
            }
            let produced = buffer.count - Int(stream.avail_out)
            if produced > 0 {
                output.append(contentsOf: buffer[0..<produced])
            }
            inputOffset = inputBytes.count - Int(stream.avail_in)
            if code == Z_STREAM_END {
                return output
            }
            if code != Z_OK && code != Z_BUF_ERROR {
                throw LiQianError.invalidIPA("IPA 压缩数据不完整")
            }
            if produced == 0 && inputOffset >= inputBytes.count && code != Z_OK {
                throw LiQianError.invalidIPA("IPA 压缩数据不完整")
            }
        }
    }
}

import Foundation

public extension Data {
    mutating func appendBE<T: FixedWidthInteger>(_ value: T) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    mutating func appendLE<T: FixedWidthInteger>(_ value: T) {
        var little = value.littleEndian
        Swift.withUnsafeBytes(of: &little) { append(contentsOf: $0) }
    }

    func integerLE<T: FixedWidthInteger>(_ type: T.Type, at offset: Int) -> T {
        let size = MemoryLayout<T>.size
        precondition(offset >= 0 && offset + size <= count)
        var value: T = 0
        _ = Swift.withUnsafeMutableBytes(of: &value) { destination in
            copyBytes(to: destination, from: offset..<(offset + size))
        }
        return T(littleEndian: value)
    }

    func integerBE<T: FixedWidthInteger>(_ type: T.Type, at offset: Int) -> T {
        let size = MemoryLayout<T>.size
        precondition(offset >= 0 && offset + size <= count)
        var value: T = 0
        _ = Swift.withUnsafeMutableBytes(of: &value) { destination in
            copyBytes(to: destination, from: offset..<(offset + size))
        }
        return T(bigEndian: value)
    }

    public func u32LE(_ offset: Int) -> UInt32 { integerLE(UInt32.self, at: offset) }
    func u32BE(_ offset: Int) -> UInt32 { integerBE(UInt32.self, at: offset) }
    public func u64LE(_ offset: Int) -> UInt64 { integerLE(UInt64.self, at: offset) }
    func u64BE(_ offset: Int) -> UInt64 { integerBE(UInt64.self, at: offset) }

    mutating func setU32LE(_ offset: Int, _ value: UInt32) {
        var little = value.littleEndian
        Swift.withUnsafeBytes(of: &little) { raw in
            replaceSubrange(offset..<(offset + 4), with: raw)
        }
    }

    mutating func setU64LE(_ offset: Int, _ value: UInt64) {
        var little = value.littleEndian
        Swift.withUnsafeBytes(of: &little) { raw in
            replaceSubrange(offset..<(offset + 8), with: raw)
        }
    }
}

enum BinaryText {
    static func cString(_ text: String) -> Data {
        var data = Data(text.utf8)
        data.append(0)
        return data
    }
}

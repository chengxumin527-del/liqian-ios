import Foundation

/// 2048-bit SRP-6a (RFC 5054) with the password derivation Apple's GrandSlam
/// server asks for: PBKDF2-HMAC-SHA256 over SHA-256(password), or over the
/// lowercase hex of that digest when the server selects `s2k_fo`.
public enum SRP {
    struct Group {
        var modulus: BigUInt
        var generator: BigUInt
        var length: Int

        static let rfc5054_2048: Group = {
            let hex = """
            AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC319294\
            3DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310D\
            CD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FB\
            D5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF74\
            7359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A\
            436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D\
            5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E73\
            03CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6\
            94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F\
            9E4AFF73
            """
            let modulus = BigUInt(bigEndian: Data(hexByteString: hex))
            return Group(modulus: modulus, generator: BigUInt(UInt32(2)), length: 256)
        }()

        static let test31: Group = Group(modulus: BigUInt(UInt32(0x7FFFFFFF)), generator: BigUInt(UInt32(2)), length: 4)
    }

    public struct Proof: Equatable {
        public var m1: Data
        public var sessionKey: Data
        public var clientPublic: Data
    }

    public struct Client {
        let group: Group
        private let secret: BigUInt
        public let publicValue: Data

        public init(privateExponent: Data) {
            self.init(group: .rfc5054_2048, privateExponent: privateExponent)
        }

        init(group: Group = .rfc5054_2048, privateExponent: Data) {
            self.group = group
            secret = BigUInt(bigEndian: privateExponent)
            let value = group.generator.modPow(secret, modulo: group.modulus)
            publicValue = value.bigEndianPadded(group.length)
        }

        public func prove(username: String, salt: Data, serverPublic: Data, derivedKey: Data) throws -> Proof {
            let length = group.length
            let N = group.modulus
            let g = group.generator
            let A = BigUInt(bigEndian: publicValue)
            let B = BigUInt(bigEndian: serverPublic)
            if (B % N) == .zero {
                throw LiQianError.crypto("GrandSlam 服务器公钥无效")
            }
            let k = BigUInt(bigEndian: Digests.sha256(concat(N.bigEndianPadded(length), g.bigEndianPadded(length))))
            let u = BigUInt(bigEndian: Digests.sha256(concat(A.bigEndianPadded(length), B.bigEndianPadded(length))))
            if u == .zero {
                throw LiQianError.crypto("GrandSlam 会话参数无效")
            }
            let x = BigUInt(bigEndian: derivedKey)
            let gx = g.modPow(x, modulo: N)
            let kgx = k.multiplied(by: gx) % N
            let base = B >= kgx ? (B - kgx) % N : (B + N - kgx) % N
            let exponent = secret + u.multiplied(by: x)
            let S = base.modPow(exponent, modulo: N)
            let sessionKey = Digests.sha256(S.bigEndianPadded(length))
            let m1 = Self.m1(
                username: username,
                salt: salt,
                clientPublic: A.bigEndianPadded(length),
                serverPublic: B.bigEndianPadded(length),
                sessionKey: sessionKey,
                group: group
            )
            return Proof(m1: m1, sessionKey: sessionKey, clientPublic: A.bigEndianPadded(length))
        }

        static func m1(username: String, salt: Data, clientPublic: Data, serverPublic: Data, sessionKey: Data, group: Group) -> Data {
            let length = group.length
            let mixed = xor(Digests.sha256(group.modulus.bigEndianPadded(length)), Digests.sha256(group.generator.bigEndianPadded(length)))
            var body = Data()
            body.append(mixed)
            body.append(Digests.sha256(Data(username.utf8)))
            body.append(salt)
            body.append(clientPublic)
            body.append(serverPublic)
            body.append(sessionKey)
            return Digests.sha256(body)
        }

        public static func expectedServerProof(clientPublic: Data, m1: Data, sessionKey: Data) -> Data {
            var body = Data()
            body.append(clientPublic)
            body.append(m1)
            body.append(sessionKey)
            return Digests.sha256(body)
        }
    }

    public static func derivedKey(password: String, salt: Data, iterations: Int, protocolName: String) -> Data {
        let digest = Digests.sha256(Data(password.utf8))
        let material = protocolName == "s2k_fo" ? Data(Digests.hex(digest).utf8) : digest
        return pbkdf2SHA256(password: material, salt: salt, iterations: max(iterations, 1), length: 32)
    }

    public static func spdKeyAndIV(sessionKey: Data) -> (key: Data, iv: Data) {
        let key = hmacSHA256(key: sessionKey, message: Data("extra data key:".utf8))
        let ivFull = hmacSHA256(key: sessionKey, message: Data("extra data iv:".utf8))
        return (key, Data(ivFull.prefix(16)))
    }

    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, length: Int) -> Data {
        var output = Data()
        var block: UInt32 = 1
        while output.count < length {
            var suffix = Data()
            suffix.appendBE(block)
            var message = salt
            message.append(suffix)
            var u = hmacSHA256(key: password, message: message)
            var mixed = [UInt8](u)
            if iterations > 1 {
                for _ in 1..<iterations {
                    u = hmacSHA256(key: password, message: u)
                    let bytes = [UInt8](u)
                    for index in 0..<mixed.count {
                        mixed[index] ^= bytes[index]
                    }
                }
            }
            output.append(contentsOf: mixed)
            block += 1
        }
        return Data(output.prefix(length))
    }

    static func hmacSHA256(key: Data, message: Data) -> Data {
        let block = 64
        var keyBytes = [UInt8](key)
        if keyBytes.count > block {
            keyBytes = [UInt8](Digests.sha256(Data(keyBytes)))
        }
        if keyBytes.count < block {
            keyBytes.append(contentsOf: repeatElement(0, count: block - keyBytes.count))
        }
        var inner = [UInt8](repeating: 0, count: block)
        var outer = [UInt8](repeating: 0, count: block)
        for index in 0..<block {
            inner[index] = keyBytes[index] ^ 0x36
            outer[index] = keyBytes[index] ^ 0x5c
        }
        inner.append(contentsOf: message)
        let innerHash = [UInt8](Digests.sha256(Data(inner)))
        outer.append(contentsOf: innerHash)
        return Digests.sha256(Data(outer))
    }
}

struct BigUInt: Comparable {
    private(set) var limbs: [UInt32]

    static let zero = BigUInt(limbs: [])

    init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    init(_ value: UInt32) {
        limbs = value == 0 ? [] : [value]
    }

    init(_ value: UInt64) {
        let low = UInt32(value & 0xFFFFFFFF)
        let high = UInt32(value >> 32)
        limbs = high == 0 ? (low == 0 ? [] : [low]) : [low, high]
    }

    init(bigEndian data: Data) {
        var parsed: [UInt32] = []
        var index = data.count
        let bytes = [UInt8](data)
        while index > 0 {
            let start = max(0, index - 4)
            var value: UInt32 = 0
            for cursor in start..<index {
                value = (value << 8) | UInt32(bytes[cursor])
            }
            parsed.append(value)
            index = start
        }
        limbs = parsed
        normalize()
    }

    var bitCount: Int {
        guard let last = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - last.leadingZeroBitCount)
    }

    func bigEndianPadded(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        for (limbIndex, limb) in limbs.enumerated() {
            for byteIndex in 0..<4 {
                let position = limbIndex * 4 + byteIndex
                if position < count {
                    bytes[count - 1 - position] = UInt8((limb >> (8 * byteIndex)) & 0xFF)
                }
            }
        }
        return Data(bytes)
    }

    func multiplied(by other: BigUInt) -> BigUInt {
        if limbs.isEmpty || other.limbs.isEmpty { return .zero }
        var result = [UInt32](repeating: 0, count: limbs.count + other.limbs.count)
        for i in 0..<limbs.count {
            var carry: UInt64 = 0
            for j in 0..<other.limbs.count {
                let slot = i + j
                let product = UInt64(limbs[i]) * UInt64(other.limbs[j]) + UInt64(result[slot]) + carry
                result[slot] = UInt32(truncatingIfNeeded: product)
                carry = product >> 32
            }
            var slot = i + other.limbs.count
            while carry > 0 && slot < result.count {
                let sum = UInt64(result[slot]) + carry
                result[slot] = UInt32(truncatingIfNeeded: sum)
                carry = sum >> 32
                slot += 1
            }
        }
        return BigUInt(limbs: result)
    }

    func modPow(_ exponent: BigUInt, modulo modulus: BigUInt) -> BigUInt {
        if modulus == .zero { return .zero }
        var result = BigUInt(UInt32(1))
        var base = self % modulus
        var exp = exponent
        while exp != .zero {
            if exp.limbs[0] & 1 == 1 {
                result = result.multiplied(by: base) % modulus
            }
            exp = exp.shiftedRight1()
            if exp != .zero {
                base = base.multiplied(by: base) % modulus
            }
        }
        return result
    }

    static func + (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        var result: [UInt32] = []
        var carry: UInt64 = 0
        let count = max(lhs.limbs.count, rhs.limbs.count)
        for index in 0..<count {
            let left = index < lhs.limbs.count ? UInt64(lhs.limbs[index]) : 0
            let right = index < rhs.limbs.count ? UInt64(rhs.limbs[index]) : 0
            let sum = left + right + carry
            result.append(UInt32(truncatingIfNeeded: sum))
            carry = sum >> 32
        }
        if carry > 0 { result.append(UInt32(carry)) }
        return BigUInt(limbs: result)
    }

    static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        var result: [UInt32] = []
        var borrow: Int64 = 0
        for index in 0..<lhs.limbs.count {
            var value = Int64(lhs.limbs[index]) - borrow
            let sub = index < rhs.limbs.count ? Int64(rhs.limbs[index]) : 0
            value -= sub
            if value < 0 {
                value += 1 << 32
                borrow = 1
            } else {
                borrow = 0
            }
            result.append(UInt32(value))
        }
        return BigUInt(limbs: result)
    }

    static func % (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        lhs.quotientAndRemainder(rhs).remainder
    }

    static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        if lhs.limbs.count != rhs.limbs.count { return lhs.limbs.count < rhs.limbs.count }
        for index in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
            if lhs.limbs[index] != rhs.limbs[index] { return lhs.limbs[index] < rhs.limbs[index] }
        }
        return false
    }

    static func == (lhs: BigUInt, rhs: BigUInt) -> Bool { lhs.limbs == rhs.limbs }

    private mutating func normalize() {
        while limbs.last == 0 { limbs.removeLast() }
    }

    private func shiftedRight1() -> BigUInt {
        var result: [UInt32] = []
        var carry: UInt32 = 0
        for limb in limbs.reversed() {
            let next = (limb >> 1) | (carry << 31)
            result.append(next)
            carry = limb & 1
        }
        return BigUInt(limbs: result.reversed())
    }

    private func shiftedLeft1() -> BigUInt {
        var result: [UInt32] = []
        var carry: UInt32 = 0
        for limb in limbs {
            result.append((limb << 1) | carry)
            carry = limb >> 31
        }
        if carry > 0 { result.append(carry) }
        return BigUInt(limbs: result)
    }

    private func quotientAndRemainder(_ divisor: BigUInt) -> (quotient: BigUInt, remainder: BigUInt) {
        if self < divisor { return (.zero, self) }
        var quotient = BigUInt.zero
        var remainder = BigUInt.zero
        let bits = bitCount
        for index in stride(from: bits - 1, through: 0, by: -1) {
            remainder = remainder.shiftedLeft1()
            if bit(index) {
                remainder = remainder + BigUInt(UInt32(1))
            }
            if remainder >= divisor {
                remainder = remainder - divisor
                quotient = quotient.withBit(index)
            }
        }
        return (quotient, remainder)
    }

    private func bit(_ index: Int) -> Bool {
        let limb = index / 32
        guard limb < limbs.count else { return false }
        return (limbs[limb] >> (index % 32)) & 1 == 1
    }

    private func withBit(_ index: Int) -> BigUInt {
        var copy = limbs
        let limb = index / 32
        while copy.count <= limb { copy.append(0) }
        copy[limb] |= 1 << UInt32(index % 32)
        return BigUInt(limbs: copy)
    }
}

private func concat(_ parts: Data...) -> Data {
    var data = Data()
    for part in parts { data.append(part) }
    return data
}

private func xor(_ left: Data, _ right: Data) -> Data {
    let count = min(left.count, right.count)
    var bytes = [UInt8](left.prefix(count))
    let other = [UInt8](right.prefix(count))
    for index in 0..<count {
        bytes[index] ^= other[index]
    }
    return Data(bytes)
}

private extension Data {
    init(hexByteString: String) {
        let filtered = hexByteString.filter { !$0.isWhitespace && $0 != "\\" }
        var bytes: [UInt8] = []
        var index = filtered.startIndex
        while index < filtered.endIndex {
            let next = filtered.index(index, offsetBy: 2, limitedBy: filtered.endIndex) ?? filtered.endIndex
            if let byte = UInt8(filtered[index..<next], radix: 16) {
                bytes.append(byte)
            }
            index = next
        }
        self.init(bytes)
    }
}

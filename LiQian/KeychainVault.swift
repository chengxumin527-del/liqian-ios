import Foundation
import Security
import LiQianCore

enum KeychainVault {
    private static let passwordService = "com.liqian.signer.appleid"
    private static let certificateService = "com.liqian.signer.certificate"

    static func savePassword(_ password: SecretString, account: String) throws {
        try password.reveal { value in
            let query = passwordQuery(account: account)
            SecItemDelete(query as CFDictionary)
            var item = query
            item[kSecValueData as String] = Data(value.utf8)
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            item[kSecAttrSynchronizable as String] = false
            let status = SecItemAdd(item as CFDictionary, nil)
            guard status == errSecSuccess else {
                throw LiQianError.crypto("密码没有留在本机钥匙串里")
            }
        }
    }

    static func loadPassword(account: String) -> SecretString? {
        var query = passwordQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        return SecretString(text)
    }

    static func deletePassword(account: String) {
        SecItemDelete(passwordQuery(account: account) as CFDictionary)
    }

    static func saveCertificate(_ der: Data, teamID: String) throws {
        let query = certificateQuery(teamID: teamID)
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = der
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecAttrSynchronizable as String] = false
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else {
            throw LiQianError.crypto("开发证书没有留在本机钥匙串里")
        }
    }

    static func loadCertificate(teamID: String) -> Data? {
        var query = certificateQuery(teamID: teamID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    static func deleteCertificate(teamID: String) {
        SecItemDelete(certificateQuery(teamID: teamID) as CFDictionary)
    }

    static func loadOrCreateKey(teamID: String) throws -> SecKey {
        if let existing = loadKey(teamID: teamID) {
            return existing
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: keyTag(teamID),
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecAttrLabel as String: "LiQian \(teamID)",
            ],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw LiQianError.crypto("无法在这台手机上生成开发密钥")
        }
        return key
    }

    static func deleteKey(teamID: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag(teamID),
        ]
        SecItemDelete(query as CFDictionary)
    }

    private static func loadKey(teamID: String) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag(teamID),
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        return (item as! SecKey)
    }

    private static func keyTag(_ teamID: String) -> Data {
        Data("com.liqian.signer.key.\(teamID)".utf8)
    }

    private static func passwordQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: passwordService,
            kSecAttrAccount as String: account,
        ]
    }

    private static func certificateQuery(teamID: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: certificateService,
            kSecAttrAccount as String: teamID,
        ]
    }
}

struct SecRSASigner: RSAKeySigning {
    let key: SecKey

    var modulusBytes: Int {
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let bits = attributes[kSecAttrKeySizeInBits as String] as? Int else {
            return 256
        }
        return max(bits / 8, 1)
    }

    func signSHA256PKCS1(message: Data) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, message as CFData, &error) else {
            throw LiQianError.crypto("本机私钥没有完成签名")
        }
        return signature as Data
    }

    func publicKeyPKCS1() throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(key),
              let data = SecKeyCopyExternalRepresentation(publicKey, nil) else {
            throw LiQianError.crypto("无法读取本机公钥")
        }
        return data as Data
    }
}

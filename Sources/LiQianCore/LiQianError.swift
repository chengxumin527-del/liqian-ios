import Foundation

public enum LiQianError: LocalizedError, Equatable {
    case invalidIPA(String)
    case encryptedBinary
    case unsupportedBinary(String)
    case enterpriseNotAllowed
    case profile(String)
    case tunnel(String)
    case apple(String)
    case crypto(String)

    public var errorDescription: String? {
        switch self {
        case .invalidIPA(let message):
            return message
        case .encryptedBinary:
            return "这个 IPA 还带着 App Store 的加密，不能在手机上重签名。请换用未加密的包，例如本仓库 Actions 打出来的未签名 IPA。本应用不会清除加密标记，也不会绕过签名校验。"
        case .unsupportedBinary(let message):
            return message
        case .enterpriseNotAllowed:
            return "这个 Apple ID 目前只有企业（In-House）团队。璃签只使用你自己的个人或公司开发证书，不会使用企业证书。"
        case .profile(let message):
            return message
        case .tunnel(let message):
            return message
        case .apple(let message):
            return message
        case .crypto(let message):
            return message
        }
    }
}

public func liqianMessage(_ error: Error) -> String {
    if let localized = error as? LocalizedError, let text = localized.errorDescription, !text.isEmpty {
        return text
    }
    return LogRedactor.redact(error.localizedDescription)
}

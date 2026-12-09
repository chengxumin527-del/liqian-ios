import Foundation

public enum PairingMode: String, Equatable {
    /// iOS 27 and later can try to pair with themselves.
    case selfPair
    /// Earlier systems need a pairing file made on a computer.
    case importedPairingFile
}

public enum InstallPathPolicy {
    public static func mode(forMajorVersion major: Int) -> PairingMode {
        major >= 27 ? .selfPair : .importedPairingFile
    }

    public static func summary(major: Int, minor: Int, patch: Int = 0) -> String {
        let version = "\(major).\(minor).\(patch)"
        switch mode(forMajorVersion: major) {
        case .selfPair:
            return "当前系统是 iOS \(version)。iOS 27 及以后可以尝试由这台手机给自己配对，不强制先从电脑导入配对文件。请打开开发者模式和 Wi-Fi，并在 App Store 的 LocalDevVPN 里连接。若本机配对失败，仍可导入电脑上生成的配对文件。"
        case .importedPairingFile:
            return "当前系统是 iOS \(version)。这个版本还不能由手机给自己配对，需要先在电脑上生成配对文件再导入。iOS 17.4 及以后通常要用远程配对文件，更早的系统通常用 lockdown 配对文件。安装前请打开开发者模式和 Wi-Fi，并连接 LocalDevVPN。没有配对通道时，签名好的 IPA 仍然可以导出。"
        }
    }

    public static let requirements: [String] = [
        "设置 → 隐私与安全性 → 开发者模式，按提示重启",
        "打开 Wi-Fi，手机保持解锁",
        "从 App Store 安装 LocalDevVPN，打开并连接",
        "只用你自己的 Apple ID。不要使用共享、泄露或企业证书",
    ]
}

public enum TunnelDefaults {
    public static let host = "10.7.0.1"
    public static let lockdownPort = 62078
    public static let usbmuxPort = 27015
}

public enum TunnelAddress {
    /// The install channel may only dial a loopback or private address. The IPA and pairing key stay on device.
    public static func isAllowed(_ host: String) -> Bool {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed == "localhost" || trimmed == "127.0.0.1" || trimmed == "::1" {
            return true
        }
        let parts = trimmed.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4, parts.allSatisfy({ (0...255).contains($0) }) else {
            return false
        }
        if parts[0] == 10 { return true }
        if parts[0] == 192 && parts[1] == 168 { return true }
        if parts[0] == 172 && (16...31).contains(parts[1]) { return true }
        return false
    }
}

import Foundation

/// A string whose default text representation never contains the secret.
/// Call `reveal` only when the value must enter the Keychain or Apple's login body.
public struct SecretString: CustomStringConvertible, CustomDebugStringConvertible {
    private let value: String

    public init(_ value: String) {
        self.value = value
    }

    public var isEmpty: Bool { value.isEmpty }

    public var description: String { "••••" }

    public var debugDescription: String { "SecretString(redacted)" }

    public func reveal<T>(_ body: (String) throws -> T) rethrows -> T {
        try body(value)
    }
}

public enum LogRedactor {
    public static func redact(_ text: String) -> String {
        var output = text
        let replacements: [(String, String)] = [
            (#"(?i)"password"\s*:\s*"[^"]*""#, #""password":"•••""#),
            (#"(?i)\bpassword=[^&\s"]*"#, "password=•••"),
            (#"(?i)"securityCode"\s*:\s*\{\s*"code"\s*:\s*"[^"]*""#, #""securityCode":{"code":"•••""#),
            (#"(?i)"code"\s*:\s*"\d{4,8}""#, #""code":"•••""#),
            (#"(?i)\bmyacinfo=[^;\s"]*"#, "myacinfo=•••"),
            (#"(?i)"myacinfo"\s*:\s*"[^"]*""#, #""myacinfo":"•••""#),
            (#"(?i)\bcookie:\s*[^\n]+"#, "cookie: •••"),
            (#"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"#, "-----PRIVATE KEY REDACTED-----"),
        ]
        for (pattern, replacement) in replacements {
            output = output.replacingOccurrences(
                of: pattern,
                with: replacement,
                options: .regularExpression
            )
        }
        return output
    }
}

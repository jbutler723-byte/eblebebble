import Foundation

struct SigningIdentity: Codable, Identifiable, Sendable {
    let id: UUID
    let name: String
    let expiry: Date
    let certificate: Data
    func remaining(at date: Date = Date()) -> TimeInterval {
        max(0, expiry.timeIntervalSince(date))
    }
    var expired: Bool { remaining() == 0 }
}

struct SigningSecret: Codable, Sendable {
    let identity: SigningIdentity
    let p12: Data
    let password: String
}

func withScratch<T>(_ body: (URL) throws -> T) throws -> T {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: dir, withIntermediateDirectories: false,
                           attributes: [.posixPermissions: 0o700, .protectionKey: FileProtectionType.complete])
    defer { try? fm.removeItem(at: dir) }
    return try body(dir)
}

import Foundation

enum Issue: String, LocalizedError {
    case broken = "Corrupt ZIP archive. The directory, stream, size or CRC check failed."
    case payload = "Missing payload. Expected one Payload/*.app with a nonempty executable."
    case encrypted = "Encrypted IPA. The ZIP or main executable is protected."
    case format = "Unsupported archive. Use a single-volume ZIP with stored or deflated files, without ZIP64 or links."
    case info = "Invalid Info.plist, version, executable name or bundle identifier."
    case binary = "Unsupported or damaged main Mach-O executable."
    case expired = "The provisioning profile has expired."
    case soon = "The provisioning profile expires within seven days."
    case system = "MinimumOSVersion exceeds this iPad’s operating system."
    case mismatch = "The provisioning profile does not match the bundle ID."
    case unknown = "Missing or unreadable profile, expiry or application identifier."
    case unsigned = "No code signature command in at least one main executable slice."
    case file = "Choose a regular .ipa file."
    case address = "Enter an HTTPS folder URL without credentials, query or fragment."
    case qr = "Could not render the QR code. Try a shorter URL."
    case icon = "Could not save the icon."
    var errorDescription: String? { rawValue }
}

enum Kind: String, Codable, CaseIterable, Identifiable {
    case unsigned = "Unsigned"
    case free = "Free developer (likely)"
    case development = "Development (tier unknown)"
    case enterprise = "Enterprise"
    case adHoc = "Ad hoc"
    case other = "Unknown / store"
    var id: Self { self }
}

enum W {
    static let title = "Parcel", add = "Import IPAs", search = "Name or bundle ID"
    static let empty = "Choose files or drop IPAs here", noHits = "No matching apps"
    static let filter = "Profile filter", all = "All profiles", sort = "Sort by"
    static let latest = "Newest", name = "Name", expiry = "Expiry"
    static let remove = "Delete copy", cancel = "Cancel", close = "Done"
    static let share = "Share IPA", details = "App details", preparing = "Checking archives"
    static let report = "Activity", unknown = "No expiry available", profile = "Profile estimate"
    static let version = "Version", minimum = "Minimum iPadOS", bundle = "Bundle ID"
    static let export = "Prepare HTTPS distribution", address = "HTTPS folder URL"
    static let build = "Generate files and QR code", manifest = "Share install-manifest.plist"
    static let icon = "Share icon.png", package = "Share app.ipa", install = "Request installation"
    static let code = "QR code for the hosted installation link"
    static let guidance = "Use an authorized HTTPS folder. Save each file there under its exact name before opening the link. Parcel does not upload files or check the server."
    static let note = "Profile labels are estimates. Signatures and device eligibility are unverified."
    static let noIcon = "No usable standalone AppIcon PNG. The manifest omits icon assets."
    static let notReady = "Export requires a readable matching profile, a signature command and a compatible OS."
    static let openFailed = "The system declined to open the installation link."
    static func summary(_ count: Int, _ total: Int) -> String { "Imported \(count) of \(total)" }
    static func days(_ n: Int) -> String { "Days remaining: \(n)" }
}

enum ImportBound: String {
    case archive = "IPA file"
    case member = "Single expanded file"
    case expanded = "Expanded archive"
    case path = "ZIP path"
    case info = "Info.plist"
    case profile = "Provisioning profile"

    var maximum: Int {
        switch self {
        case .archive: return 4_294_967_295
        case .member: return 2_147_483_648
        case .expanded: return 8_589_934_592
        case .path: return 4096
        case .info: return 16_777_216
        case .profile: return 8_388_608
        }
    }

    func check(_ actual: Int, file: String = "") throws {
        if actual > maximum {
            let context = file.isEmpty ? "" : " (" + String(file.suffix(150)) + ")"
            throw ImportMessage(text: rawValue + context + " exceeds the limit. " +
                actual.formatted() + " bytes measured, " + maximum.formatted() + " bytes allowed.")
        }
    }

    static func checkSource(_ url: URL, known: Int?) throws {
        if let known {
            try archive.check(known)
        } else {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let length = try handle.seekToEnd()
            try archive.check(Int(clamping: length))
        }
    }
}

struct ImportMessage: LocalizedError {
    let text: String
    var errorDescription: String? { text }
}

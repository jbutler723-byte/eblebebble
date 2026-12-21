import Foundation

struct SigningProfile: Sendable {
    let raw, entitlements: Data
    let bundleIdentifier: String
    let devices: [String]?
    let allDevices: Bool
    let certificates: [Data]
    let expiry: Date
    let targetUDID: String?

    func validate(_ bundle: String, identity: SigningIdentity) throws {
        guard bundle == bundleIdentifier else { throw SigningError.bundleMismatch }
        guard expiry > Date(), !identity.expired else { throw SigningError.expired }
        guard certificates.contains(identity.certificate) else { throw SigningError.identity }
        if let devices {
            guard let targetUDID, !targetUDID.isEmpty else { throw SigningError.missingDeviceIdentifier }
            guard devices.contains(where: { $0.caseInsensitiveCompare(targetUDID) == .orderedSame })
            else { throw SigningError.deviceMismatch(targetUDID) }
        } else if !allDevices { throw SigningError.profile }
    }
}

enum ProfileImporter {
    static func `import`(_ url: URL, targetUDID: String? = nil) throws -> SigningProfile {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return try self.import(Data(contentsOf: url), targetUDID: targetUDID)
    }

    static func `import`(_ data: Data, targetUDID: String? = nil) throws -> SigningProfile {
        try withScratch { dir in
            let src = dir.appendingPathComponent("profile")
            let dst = dir.appendingPathComponent("payload")
            try data.write(to: src)
            guard parcel_profile(src.path,dst.path),
                  let p = dictionary(try Data(contentsOf: dst)),
                  let ent = p["Entitlements"] as? Plist,
                  let app = ent["application-identifier"] as? String,
                  let prefix = (p["ApplicationIdentifierPrefix"] as? [String])?.first,
                  app.hasPrefix(prefix + "."), app.count > prefix.count + 1, !app.contains("*"),
                  let expiry = p["ExpirationDate"] as? Date,
                  let certs = p["DeveloperCertificates"] as? [Data] else { throw SigningError.profile }
            // Managed app configuration can supply the hardware UDID. IDFV is not a UDID.
            let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
            let current = (managed?["DeviceUDID"] as? String) ?? targetUDID
            return SigningProfile(raw: data,
                entitlements: try PropertyListSerialization.data(fromPropertyList: ent, format: .xml, options: 0),
                bundleIdentifier: String(app.dropFirst(prefix.count + 1)),
                devices: p["ProvisionedDevices"] as? [String], allDevices: p["ProvisionsAllDevices"] as? Bool == true,
                certificates: certs, expiry: expiry, targetUDID: current)
        }
    }
}

enum EntitlementsInjector {
    static func verify(_ app: URL, _ binary: URL, _ profile: SigningProfile, _ dir: URL) throws {
        let xml = dir.appendingPathComponent("signed.xml")
        guard try Data(contentsOf: app.appendingPathComponent("embedded.mobileprovision")) == profile.raw,
              parcel_entitlements(binary.path,xml.path),
              let actual = dictionary(try Data(contentsOf: xml)), let expected = dictionary(profile.entitlements),
              NSDictionary(dictionary: actual).isEqual(to: expected) else { throw SigningError.profile }
    }
}

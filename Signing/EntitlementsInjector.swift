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
    static func soleDevice(_ devices: [String]?) -> String? {
        guard let devices, devices.count == 1, let id = devices.first, !id.isEmpty else { return nil }
        return id
    }

    // The imported allowlist alone cannot identify the device running Parcel.
    private static func hostDevice(in dir: URL) -> String? {
        #if targetEnvironment(simulator) && DEBUG
        // Use a separate, signed fixture for the simulated host, only under XCTest.
        let url = Bundle.allBundles.first { $0.bundleURL.pathExtension == "xctest" }?
            .url(forResource: "other", withExtension: "mobileprovision", subdirectory: "Fixtures")
        #else
        let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
        #endif
        let output = dir.appendingPathComponent("host.plist")
        guard let url, parcel_profile(url.path, output.path),
              let raw = try? Data(contentsOf: output), let host = dictionary(raw),
              let expiry = host["ExpirationDate"] as? Date, expiry > Date(),
              host["ProvisionsAllDevices"] as? Bool != true else { return nil }
        return soleDevice(host["ProvisionedDevices"] as? [String])
    }

    static func `import`(_ url: URL) throws -> SigningProfile {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return try self.import(Data(contentsOf: url))
    }

    static func `import`(_ data: Data) throws -> SigningProfile {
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
            let devices = p["ProvisionedDevices"] as? [String]
            if p["ProvisionedDevices"] != nil && devices == nil { throw SigningError.profile }
            let current = devices == nil ? nil : hostDevice(in: dir)
            return SigningProfile(raw: data,
                entitlements: try PropertyListSerialization.data(fromPropertyList: ent, format: .xml, options: 0),
                bundleIdentifier: String(app.dropFirst(prefix.count + 1)),
                devices: devices, allDevices: p["ProvisionsAllDevices"] as? Bool == true,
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

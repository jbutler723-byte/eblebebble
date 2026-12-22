import Foundation

enum SigningError: Error, Equatable {
    case archive, architecture, encrypted, identity, profile, expired, bundleMismatch
    case missingDeviceIdentifier, deviceMismatch(String), resources, signature, native, unsupportedMode, keychain(Int32), io(String)
}

extension SigningError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .profile: return "The profile failed verification. Check its signing certificate and bundle identifier."
        case .identity: return "Check the P12 password and whether the profile includes this certificate."
        case .bundleMismatch: return "A matching app or extension profile is missing."
        case .expired: return "A signing certificate or provisioning profile expired."
        case .encrypted: return "This executable is encrypted. Export your own unencrypted build from Xcode."
        case .keychain(let code): return "Keychain error \(code)."
        case .io(let message): return message
        case .deviceMismatch(let id): return "The provisioning profile does not list UDID \(id)."
        case .missingDeviceIdentifier: return "Parcel could not identify one device from its own provisioning profile."
        default: return nil
        }
    }
}

extension Notification.Name {
    static let parcelDeviceMismatch = Notification.Name("ParcelDeviceMismatch")
}

enum Signer {
    enum Mode: Sendable { case cms }

    static func sign(ipa: URL, identity: SigningIdentity, profile: SigningProfile,
                     mode: Mode, adHoc: Bool, extensions: [SigningProfile] = []) async throws(SigningError) -> URL {
        guard !adHoc else { throw SigningError.unsupportedMode }
        do {
            let secret = try await IdentityStore.shared.secret(identity)
            return try await SigningWorker.shared.run(ipa,secret,profile,extensions)
        } catch let error as SigningError {
            if case .deviceMismatch(let udid) = error {
                await MainActor.run {
                    NotificationCenter.default.post(name: .parcelDeviceMismatch, object: udid)
                }
            }
            throw error
        }
        catch { throw .io(error.localizedDescription) }
    }
}

private actor SigningWorker {
    static let shared = SigningWorker()

    func run(_ ipa: URL, _ secret: SigningSecret, _ main: SigningProfile, _ extras: [SigningProfile]) throws -> URL {
        let scoped = ipa.startAccessingSecurityScopedResource()
        defer { if scoped { ipa.stopAccessingSecurityScopedResource() } }
        return try withScratch { dir in
            let app = try BundleWalker.extract(ipa, into: dir)
            let nodes = try BundleWalker.walk(app)
            guard let root = nodes.last, root.bundle?.path == app.path else { throw SigningError.archive }
            let identity = secret.identity
            var profiles = [String: SigningProfile]()
            for input in [main] + extras {
                let p = try ProfileImporter.import(input.raw)
                guard profiles[p.bundleIdentifier] == nil else { throw SigningError.profile }
                profiles[p.bundleIdentifier] = p
            }
            guard root.identifier == main.bundleIdentifier else { throw SigningError.bundleMismatch }
            for node in nodes {
                _ = try Universal(Data(contentsOf: node.executable, options: .mappedIfSafe))
                if node.rank == 2 || node.rank == 4 {
                    guard let p = profiles[node.identifier] else { throw SigningError.bundleMismatch }
                    try p.validate(node.identifier, identity: identity)
                }
            }
            let key = dir.appendingPathComponent("identity.p12")
            let cert = dir.appendingPathComponent("leaf.der")
            let prov = dir.appendingPathComponent("sign.mobileprovision")
            try secret.p12.write(to: key, options: .completeFileProtection)
            try identity.certificate.write(to: cert)
            for node in nodes {
                try Task.checkCancellation()
                let needsProfile = node.rank == 2 || node.rank == 4
                guard let p = profiles[needsProfile ? node.identifier : root.identifier] else {
                    throw SigningError.profile
                }
                try p.raw.write(to: prov)
                if needsProfile, let bundle = node.bundle {
                    try p.raw.write(to: bundle.appendingPathComponent("embedded.mobileprovision"))
                }
                try Universal.sign(node.executable) {
                    try CodeResources.regenerate(node, key: key, password: secret.password, profile: prov)
                    if needsProfile, let bundle = node.bundle {
                        try EntitlementsInjector.verify(bundle,node.executable,p,dir)
                    }
                }
                try MachO.verifySignature(node.executable, certificate: cert, bundle: node.bundle)
            }
            let output = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".app")
            try FileManager.default.moveItem(at: app, to: output)
            return output
        }
    }
}

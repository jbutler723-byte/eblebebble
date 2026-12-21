import Foundation

enum CodeResources {
    static func regenerate(_ node: BundleWalker.Node, key: URL, password: String, profile: URL) throws {
        let fm = FileManager.default
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: node.executable.path)
        if let dir = node.bundle?.appendingPathComponent("_CodeSignature") {
            if fm.fileExists(atPath: dir.path) { try fm.removeItem(at: dir) }
        }
        // Force ZBundle to seal nested code and resources before signing each parent.
        guard parcel_sign((node.bundle ?? node.executable).path,key.path,password,profile.path,node.bundle == nil) else { throw SigningError.native }
        guard let bundle = node.bundle else { return }
        let seal = bundle.appendingPathComponent("_CodeSignature/CodeResources")
        guard let p = dictionary(try Data(contentsOf: seal)), p["files2"] is Plist else {
            throw SigningError.resources
        }
    }
}

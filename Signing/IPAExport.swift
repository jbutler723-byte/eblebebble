import Foundation

private extension Data {
    mutating func little<T: FixedWidthInteger>(_ n: T) {
        var v = n.littleEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }
}

enum IPAExport {
    static func signAndPackage(_ record: Record, identity: SigningIdentity,
                               profiles: [SigningProfile]) async throws -> URL {
        guard let main = profiles.first(where: { $0.bundleIdentifier == record.bundle }) else {
            throw SigningError.bundleMismatch
        }
        let app = try await Signer.sign(ipa: record.ipa, identity: identity, profile: main,
            mode: .cms, adHoc: false, extensions: profiles.filter { $0.bundleIdentifier != record.bundle })
        defer { try? FileManager.default.removeItem(at: app) }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        do {
            let out = folder.appendingPathComponent("Signed.ipa")
            try write(app, to: out)
            return out
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
    }

    // ZIP32 with stored entries. Preserve Unix executable bits and never follow links.
    static func write(_ app: URL, to output: URL) throws {
        let fm = FileManager.default
        guard app.pathExtension == "app", output.pathExtension == "ipa",
              !(output.standardizedFileURL.path.hasPrefix(app.standardizedFileURL.path + "/")),
              try app.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true,
              fm.fileExists(atPath: app.appendingPathComponent("embedded.mobileprovision").path),
              fm.fileExists(atPath: app.appendingPathComponent("_CodeSignature/CodeResources").path)
        else { throw SigningError.resources }
        let executablePaths = Set(try BundleWalker.walk(app).map { $0.executable.path })
        try Data().write(to: output, options: .withoutOverwriting)
        var done = false
        defer { if !done { try? fm.removeItem(at: output) } }
        let handle = try FileHandle(forWritingTo: output)
        defer { try? handle.close() }
        var directory = Data()
        var count = 0
        func u32(_ value: UInt64) throws -> UInt32 {
            guard value < UInt64(UInt32.max) else { throw SigningError.archive }
            return UInt32(value)
        }
        func add(_ folder: URL, _ prefix: String) throws {
            for url in try fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
                try Task.checkCancellation()
                let item = try url.resourceValues(forKeys: [.isSymbolicLinkKey,.isDirectoryKey,.isRegularFileKey])
                guard item.isSymbolicLink != true, !url.lastPathComponent.contains("\\") else {
                    throw SigningError.archive
                }
                let path = prefix + "/" + url.lastPathComponent
                if item.isDirectory == true { try add(url, path); continue }
                let name = Data(path.utf8)
                guard item.isRegularFile == true, count < 65534, name.count <= 4096 else {
                    throw SigningError.archive
                }
                let offset = try u32(handle.offset())
                let bytes = try Data(contentsOf: url, options: .mappedIfSafe)
                let size = try u32(UInt64(bytes.count))
                var crc = UInt32.max
                for b in bytes { crc = (crc >> 8) ^ IPAZip.crcTable[Int((crc ^ UInt32(b)) & 255)] }
                var common = Data()
                for field: UInt16 in [20, 0x800, 0, 0, 33] { common.little(field) }
                common.little(~crc)
                common.little(size)
                common.little(size)
                common.little(UInt16(name.count))
                common.little(UInt16(0))
                var local = Data()
                local.little(UInt32(0x04034b50))
                local.append(common)
                local.append(name)
                try handle.write(contentsOf: local)
                try handle.write(contentsOf: bytes)
                directory.little(UInt32(0x02014b50))
                directory.little(UInt16(0x0314))
                directory.append(common)
                directory.append(Data(count: 6))
                let mode: UInt32 = executablePaths.contains(url.path) || fm.isExecutableFile(atPath: url.path)
                    ? 0o100755 : 0o100644
                directory.little(mode << 16)
                directory.little(offset)
                directory.append(name)
                count += 1
            }
        }
        try add(app, "Payload/" + app.lastPathComponent)
        let start = try u32(handle.offset())
        let length = try u32(UInt64(directory.count))
        _ = try u32(UInt64(start) + UInt64(length) + 22)
        directory.little(UInt32(0x06054b50))
        directory.little(UInt32(0))
        directory.little(UInt16(count))
        directory.little(UInt16(count))
        directory.little(length)
        directory.little(start)
        directory.little(UInt16(0))
        try handle.write(contentsOf: directory)
        try handle.close()
        let archive = try IPAZip(Data(contentsOf: output, options: .mappedIfSafe))
        guard archive.items.count == count else { throw SigningError.archive }
        for item in archive.items { _ = try archive.check(item, retain: 0) }
        done = true
    }
}

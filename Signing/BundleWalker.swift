import Foundation

enum BundleWalker {
    struct Node {
        let bundle: URL?
        let executable: URL
        let identifier: String
        let rank: Int
    }

    static func extract(_ ipa: URL, into root: URL) throws -> URL {
        let archive = try IPAZip(Data(contentsOf: ipa, options: .mappedIfSafe))
        let fm = FileManager.default
        var apps = Set<String>()
        for item in archive.items {
            let parts = item.path.split(separator: "/")
            guard parts.count >= 2, parts[0] == "Payload", parts[1].hasSuffix(".app") else { continue }
            guard !parts.contains("."), !parts.contains("..") else { throw SigningError.archive }
            apps.insert(String(parts[1]))
            guard apps.count == 1 else { throw SigningError.archive }
            if item.path.hasSuffix("/") { continue }
            let dest = root.appendingPathComponent(item.path)
            try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            try archive.check(item, retain: item.size).write(to: dest, options: .withoutOverwriting)
        }
        guard let name = apps.first else { throw SigningError.archive }
        return root.appendingPathComponent("Payload").appendingPathComponent(name)
    }

    static func walk(_ app: URL) throws -> [Node] {
        let fm = FileManager.default
        var nodes = [Node]()
        func visit(_ url: URL) throws {
            let flags = try url.resourceValues(forKeys: [.isDirectoryKey,.isSymbolicLinkKey])
            guard flags.isSymbolicLink != true else { throw SigningError.archive }
            if flags.isDirectory != true {
                if url.pathExtension == "dylib" {
                    nodes.append(Node(bundle: nil, executable: url, identifier: "", rank: 1))
                }
                return
            }
            for child in try fm.contentsOfDirectory(at: url, includingPropertiesForKeys: nil) {
                try visit(child)
            }
            let ranks = ["framework": 0, "appex": 2, "plugin": 3, "app": 4, "bundle": 3]
            guard let rank = ranks[url.pathExtension.lowercased()] else { return }
            let info = url.appendingPathComponent("Info.plist")
            if rank == 3 && !fm.fileExists(atPath: info.path) { return }
            guard let p = dictionary(try Data(contentsOf: info)) else { throw SigningError.archive }
            if rank == 3 && p["CFBundleExecutable"] == nil { return }
            guard let id = p["CFBundleIdentifier"] as? String, !id.isEmpty,
                  let name = p["CFBundleExecutable"] as? String, !name.isEmpty,
                  ![".",".."].contains(name), !name.contains("/"), !name.utf8.contains(0)
            else { throw SigningError.archive }
            let exe = url.appendingPathComponent(name)
            guard try exe.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
            else { throw SigningError.archive }
            nodes.append(Node(bundle: url, executable: exe, identifier: id, rank: rank))
        }
        try visit(app)
        return nodes.sorted { $0.rank < $1.rank }
    }
}

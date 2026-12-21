import Foundation

actor Vault {
    static let shared = Vault()
    static let root = URL.applicationSupportDirectory.appendingPathComponent("Parcel", isDirectory: true)
    private let fm = FileManager.default

    func load() throws -> ([Record], [String]) {
        try fm.createDirectory(at: Self.root, withIntermediateDirectories: true)
        var records = [Record]()
        var failures = [String]()
        for folder in try fm.contentsOfDirectory(at: Self.root, includingPropertiesForKeys: nil) {
            guard let id = UUID(uuidString: folder.lastPathComponent) else { continue }
            do {
                let bytes = try Data(contentsOf: folder.appendingPathComponent("record.json"))
                let record = try JSONDecoder().decode(Record.self, from: bytes)
                guard record.id == id, fm.fileExists(atPath: record.ipa.path) else { throw Issue.file }
                records.append(record)
            } catch { failures.append(folder.lastPathComponent + " — " + error.localizedDescription) }
        }
        return (records, failures)
    }

    func store(_ source: URL) throws -> Record {
        let access = source.startAccessingSecurityScopedResource()
        defer { if access { source.stopAccessingSecurityScopedResource() } }
        guard source.isFileURL, source.pathExtension.lowercased() == "ipa" else { throw Issue.file }
        let id = UUID()
        let folder = Self.root.appendingPathComponent(id.uuidString, isDirectory: true)
        let copy = folder.appendingPathComponent("app.ipa")
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        do {
            var problem: NSError?
            var failure: Error?
            NSFileCoordinator().coordinate(readingItemAt: source, options: .withoutChanges, error: &problem) { url in
                do {
                    let values = try url.resourceValues(forKeys: [.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey])
                    guard values.isRegularFile == true, values.isSymbolicLink != true else { throw Issue.file }
                    try ImportBound.checkSource(url, known: values.fileSize)
                    try FileManager.default.copyItem(at: url, to: copy)
                } catch { failure = error }
            }
            if let problem { throw problem }
            if let failure { throw failure }
            let record = try Inspect.inspect(copy,id: id)
            try JSONEncoder().encode(record).write(to: folder.appendingPathComponent("record.json"), options: .atomic)
            return record
        } catch {
            try? fm.removeItem(at: folder)
            throw error
        }
    }

    func remove(_ record: Record) throws { try fm.removeItem(at: record.folder) }
}

struct Distribution {
    let manifest: URL
    let link: URL
    let icon: Bool

    init(_ record: Record, address: String) throws {
        if let issue = record.issues(Date()).first(where: { $0 != .soon }) { throw issue }
        guard let base = URL(string: address.trimmingCharacters(in: .whitespacesAndNewlines)),
              base.scheme?.lowercased() == "https", let host = base.host, !host.isEmpty,
              base.user == nil, base.password == nil, base.query == nil, base.fragment == nil else { throw Issue.address }
        let filename = "install-manifest.plist"
        let hasIcon = FileManager.default.fileExists(atPath: record.icon.path)
        var assets = [["kind":"software-package","url":base.appendingPathComponent("app.ipa").absoluteString]]
        if hasIcon {
            for kind in ["display-image","full-size-image"] {
                assets.append(["kind":kind,"url":base.appendingPathComponent("icon.png").absoluteString])
            }
        }
        let metadata = ["kind":"software","bundle-identifier":record.bundle,"bundle-version":record.build,"title":record.name]
        let item: Plist = ["assets":assets,"metadata":metadata]
        let xml = try PropertyListSerialization.data(fromPropertyList: ["items":[item]], format: .xml, options: 0)
        let url = record.folder.appendingPathComponent(filename)
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        guard let encoded = base.appendingPathComponent(filename).absoluteString.addingPercentEncoding(withAllowedCharacters: allowed),
              let request = URL(string: "itms-services://?action=download-manifest&url="+encoded) else { throw Issue.address }
        try xml.write(to: url,options: .atomic)
        manifest = url
        link = request
        icon = hasIcon
    }
}

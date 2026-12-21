import Foundation
import ImageIO
import UniformTypeIdentifiers

typealias Plist = [String: Any]

func dictionary(_ data: Data) -> Plist? {
    (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? Plist
}

struct Record: Identifiable, Codable, Sendable {
    let id: UUID
    let added: Date
    let name, bundle, version, build: String
    let minimum: String?
    let kind: Kind
    let expires: Date?
    let matches: Bool?
    var folder: URL { Vault.root.appendingPathComponent(id.uuidString) }
    var ipa: URL { folder.appendingPathComponent("app.ipa") }
    var icon: URL { folder.appendingPathComponent("icon.png") }

    func issues(_ date: Date) -> [Issue] {
        var result = [Issue]()
        if kind == .unsigned { result.append(.unsigned) }
        if matches == false { result.append(.mismatch) }
        if matches == nil || expires == nil { result.append(.unknown) }
        if let expires {
            if expires <= date { result.append(.expired) }
            else if expires.timeIntervalSince(date) <= 604800 { result.append(.soon) }
        }
        if let minimum, let os = Self.parseOS(minimum),
           !ProcessInfo.processInfo.isOperatingSystemAtLeast(os) { result.append(.system) }
        return result
    }

    static func parseOS(_ text: String) -> OperatingSystemVersion? {
        let parts = text.components(separatedBy: ".")
        let numbers = parts.compactMap { Int($0) }
        guard (1...3).contains(parts.count), numbers.count == parts.count,
              numbers.allSatisfy({ (0...65535).contains($0) }) else { return nil }
        let v = numbers + [0,0]
        return OperatingSystemVersion(majorVersion: v[0], minorVersion: v[1], patchVersion: v[2])
    }
}

enum Inspect {
    // The XML view is informational. This is not a CMS trust check.
    static func profile(_ data: Data) -> Plist {
        guard let start = data.range(of: Data("<?xml".utf8))?.lowerBound,
              let end = data.range(of: Data("</plist>".utf8), in: start..<data.endIndex)?.upperBound
        else { return [:] }
        return dictionary(data.subdata(in: start..<end)) ?? [:]
    }

    static func match(_ profile: Plist, _ bundle: String) -> Bool? {
        guard let ent = profile["Entitlements"] as? Plist,
              let value = ent["application-identifier"] as? String,
              let dot = value.firstIndex(of: "."),
              let prefixes = profile["ApplicationIdentifierPrefix"] as? [String],
              prefixes.contains(String(value[..<dot])) else { return nil }
        let rule = String(value[value.index(after: dot)...])
        if rule == "*" { return true }
        if rule.hasSuffix(".*") { return bundle.hasPrefix(String(rule.dropLast())) }
        return rule == bundle
    }

    static func label(_ p: Plist, signed: Bool) -> Kind {
        guard signed else { return .unsigned }
        if p["ProvisionsAllDevices"] as? Bool == true { return .enterprise }
        guard let devices = p["ProvisionedDevices"] as? [String], !devices.isEmpty,
              let ent = p["Entitlements"] as? Plist,
              let debug = ent["get-task-allow"] as? Bool else { return .other }
        if !debug { return .adHoc }
        return p["LocalProvision"] as? Bool == true ? .free : .development
    }

    static func signed(_ data: Data, size: Int) throws -> Bool {
        func slice(_ start: Int, _ length: Int) throws -> Bool {
            let magic = try data.number(start)
            guard magic == 0xfeedfacf || magic == 0xfeedface,
                  try data.number(start+12) == 2 else { throw Issue.binary }
            let count = try data.number(start+16)
            var pos = start + (magic == 0xfeedfacf ? 32 : 28)
            let end = try pos + data.number(start+20)
            guard count <= 65536, end <= start+length, end <= data.count else { throw Issue.binary }
            var found = false
            for _ in 0..<count {
                let cmd = try data.number(pos), n = try data.number(pos+4)
                guard n >= 8, pos+n <= end else { throw Issue.binary }
                if cmd == 0x21 || cmd == 0x2c {
                    guard n >= 20 else { throw Issue.binary }
                    if try data.number(pos+16) != 0 { throw Issue.encrypted }
                }
                if cmd == 0x1d {
                    guard n >= 16, try data.number(pos+12) > 0,
                          try data.number(pos+8)+data.number(pos+12) <= length else { throw Issue.binary }
                    found = true
                }
                pos += n
            }
            guard pos == end else { throw Issue.binary }
            return found
        }
        guard try data.number(0, big: true) == 0xcafebabe else { return try slice(0,size) }
        let count = try data.number(4, big: true)
        guard (1...32).contains(count) else { throw Issue.binary }
        var all = true
        for i in 0..<count {
            let offset = try data.number(16+20*i, big: true)
            let length = try data.number(20+20*i, big: true)
            guard offset+length <= size else { throw Issue.binary }
            if try !slice(offset,length) { all = false }
        }
        return all
    }

    static func inspect(_ file: URL, id: UUID) throws -> Record {
        let zip = try IPAZip(Data(contentsOf: file, options: .alwaysMapped))
        let infos = zip.items.filter {
            let parts = $0.path.components(separatedBy: "/")
            return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
        }
        guard infos.count == 1, let entry = infos.first, entry.size > 0 else { throw Issue.payload }
        try ImportBound.info.check(entry.size)
        let root = String(entry.path.dropLast(10))
        guard let info = dictionary(try zip.check(entry, retain: entry.size)),
              let bundle = info["CFBundleIdentifier"] as? String, !bundle.isEmpty,
              bundle.range(of: "^[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*$", options: .regularExpression) != nil,
              let exe = info["CFBundleExecutable"] as? String, !exe.isEmpty, !exe.contains("/"),
              let version = info["CFBundleShortVersionString"] as? String, !version.isEmpty,
              let build = info["CFBundleVersion"] as? String, !build.isEmpty else { throw Issue.info }
        let minimum = info["MinimumOSVersion"] as? String
        if info["MinimumOSVersion"] != nil && minimum.flatMap(Record.parseOS) == nil { throw Issue.info }
        let name = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? bundle
        var icons = ["AppIcon"]
        for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
            if let group = info[key] as? Plist, let primary = group["CFBundlePrimaryIcon"] as? Plist {
                icons += primary["CFBundleIconFiles"] as? [String] ?? []
            }
        }
        icons += info["CFBundleIconFiles"] as? [String] ?? []
        let stems = icons.prefix(64).filter { !$0.isEmpty }.map { ($0 as NSString).deletingPathExtension }
        var best = 0, candidates = 0
        var p = Plist()
        var signature: Bool?
        for item in zip.items where item.path != entry.path {
            let leaf = String(item.path.dropFirst(root.count))
            if item.path == root+exe {
                guard item.size > 0 else { throw Issue.payload }
                let binary = try zip.check(item, retain: 33_554_432)
                signature = try signed(binary, size: item.size)
            } else if item.path == root+"embedded.mobileprovision" {
                try ImportBound.profile.check(item.size)
                p = profile(try zip.check(item, retain: item.size))
            } else if item.path.hasPrefix(root), !leaf.contains("/"), leaf.hasSuffix(".png"),
                      item.size <= 8_388_608, candidates < 64, stems.contains(where: { leaf.hasPrefix($0) }) {
                candidates += 1
                let data = try zip.check(item, retain: item.size)
                guard let source = CGImageSourceCreateWithData(data as CFData,nil),
                      let props = CGImageSourceCopyPropertiesAtIndex(source,0,nil) as? [CFString:Any],
                      let width = props[kCGImagePropertyPixelWidth] as? Int,
                      let height = props[kCGImagePropertyPixelHeight] as? Int,
                      width == height, width > best, width <= 2048,
                      let image = CGImageSourceCreateImageAtIndex(source,0,nil) else { continue }
                let out = file.deletingLastPathComponent().appendingPathComponent("icon.png")
                guard let target = CGImageDestinationCreateWithURL(out as CFURL, UTType.png.identifier as CFString,1,nil) else { throw Issue.icon }
                CGImageDestinationAddImage(target,image,nil)
                guard CGImageDestinationFinalize(target) else { throw Issue.icon }
                best = width
            } else { _ = try zip.check(item, retain: 0) }
        }
        guard let signature else { throw Issue.payload }
        return Record(id: id, added: Date(), name: name.isEmpty ? bundle : name, bundle: bundle,
                      version: version, build: build, minimum: minimum, kind: label(p,signed: signature),
                      expires: p["ExpirationDate"] as? Date, matches: match(p,bundle))
    }
}

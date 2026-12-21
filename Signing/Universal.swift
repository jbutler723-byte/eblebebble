import Foundation

struct Universal {
    struct Slice {
        let range: Range<Int>
        let alignment: Int
    }

    let header: Data
    let slices: [Slice]
    let wide: Bool
    let big: Bool

    init(_ bytes: Data) throws {
        let magic = try bytes.number(0, big: true)
        wide = magic == 0xcafebabf || magic == 0xbfbafeca
        big = magic == 0xcafebabe || magic == 0xcafebabf
        if !wide && !big && magic != 0xbebafeca {
            header = Data()
            slices = [Slice(range: 0..<bytes.count, alignment: 1)]
            _ = try MachO.signature(bytes)
            return
        }
        let order = big
        let width = wide ? 8 : 4
        let stride = wide ? 32 : 20
        func read(_ offset: Int, _ size: Int = 4) throws -> Int {
            let n = try bytes.number(offset, size, big: order)
            guard n >= 0 else { throw SigningError.architecture }
            return n
        }
        let count = try read(4)
        let end = 8 + count * stride
        guard (1...64).contains(count), end <= bytes.count else { throw SigningError.architecture }
        header = bytes.subdata(in: 0..<end)
        var entries = [Slice]()
        var seen = Set<Int>()
        for i in 0..<count {
            let p = 8 + i * stride
            let off = try read(p + 8, width), length = try read(p + 8 + width, width)
            let power = try read(p + 8 + 2 * width)
            guard power <= 24, off >= end, off % (1 << power) == 0,
                  length >= 28, length <= bytes.count, off <= bytes.count - length else {
                throw SigningError.architecture
            }
            let range = off..<off+length
            let cpu = try read(p), sub = try read(p + 4)
            guard !entries.contains(where: { $0.range.overlaps(range) }),
                  seen.insert((cpu << 32) | sub).inserted,
                  try bytes.number(off + 4) == cpu, try bytes.number(off + 8) == sub else {
                throw SigningError.architecture
            }
            _ = try MachO.signature(bytes.subdata(in: range))
            entries.append(Slice(range: range, alignment: 1 << power))
        }
        slices = entries
    }

    static func sign(_ url: URL, operation: () throws -> Void) throws {
        let original = try Data(contentsOf: url)
        let fat = try Universal(original)
        if fat.header.isEmpty { return try operation() }
        var output = fat.header
        let width = fat.wide ? 8 : 4
        for (index, slice) in fat.slices.enumerated() {
            try original.subdata(in: slice.range).write(to: url, options: .atomic)
            try operation()
            let signed = try Data(contentsOf: url)
            let pad = (slice.alignment - output.count % slice.alignment) % slice.alignment
            output.append(Data(count: pad))
            let pos = 16 + index * (fat.wide ? 32 : 20)
            for (j, value) in [output.count,signed.count].enumerated() {
                guard fat.wide || value <= Int(UInt32.max) else { throw SigningError.architecture }
                for k in 0..<width {
                    let shift = 8 * (fat.big ? width - 1 - k : k)
                    output[pos + j * width + k] = UInt8(truncatingIfNeeded: value >> shift)
                }
            }
            output.append(signed)
        }
        try output.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }
}

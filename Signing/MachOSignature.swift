import Foundation
import CryptoKit

// ZArchO handles __LINKEDIT growth and CodeDirectory creation. Check its output independently.
enum MachO {
    static func signature(_ bytes: Data) throws -> Range<Int>? {
        let magic = try bytes.number(0)
        let sizeOfHeader = magic == 0xfeedfacf ? 32 : 28
        guard magic == 0xfeedfacf || magic == 0xfeedface,
              try [7,12,0x01000007,0x0100000c,0x0200000c].contains(bytes.number(4)) else {
            throw SigningError.architecture
        }
        let end = try sizeOfHeader + bytes.number(20)
        guard end <= bytes.count else { throw SigningError.signature }
        var cursor = sizeOfHeader
        var result: Range<Int>?
        for _ in 0..<(try bytes.number(16)) {
            let cmd = try bytes.number(cursor)
            let size = try bytes.number(cursor + 4)
            guard size >= 8, size % (sizeOfHeader == 32 ? 8 : 4) == 0, cursor + size <= end else { throw SigningError.signature }
            if cmd == 0x1d {
                guard result == nil, size == 16 else { throw SigningError.signature }
                let start = try bytes.number(cursor + 8)
                let limit = try start + bytes.number(cursor + 12)
                guard start >= end, limit <= bytes.count else { throw SigningError.signature }
                result = start..<limit
            }
            if cmd == 0x2c || cmd == 0x21 {
                guard size >= 20, try bytes.number(cursor + 16) == 0 else { throw SigningError.encrypted }
            }
            cursor += size
        }
        guard cursor == end else { throw SigningError.signature }
        return result
    }

    static func verifySignature(_ url: URL, certificate: URL, bundle: URL? = nil) throws {
        let file = try Data(contentsOf: url, options: .mappedIfSafe)
        for slice in try Universal(file).slices {
            try verifySlice(file.subdata(in: slice.range), certificate: certificate, bundle: bundle)
        }
    }

    private static func verifySlice(_ file: Data, certificate: URL, bundle: URL?) throws {
        guard let range = try signature(file) else { throw SigningError.signature }
        let blob = file.subdata(in: range)
        func be(_ offset: Int) throws -> Int { try blob.number(offset, big: true) }
        let length = try be(4), count = try be(8)
        guard try be(0) == 0xfade0cc0, length <= blob.count, 12 + count * 8 <= length else {
            throw SigningError.signature
        }
        var slots = [Int: Data]()
        for i in 0..<count {
            let kind = try be(12 + 8*i), pos = try be(16 + 8*i)
            let size = try be(pos + 4)
            guard pos >= 12 + 8*count, size >= 8, pos + size <= length, slots[kind] == nil else {
                throw SigningError.signature
            }
            slots[kind] = blob.subdata(in: pos..<pos+size)
        }
        guard let cd = slots[0], let wrapper = slots[0x10000], wrapper.count > 8,
              try wrapper.number(0, big: true) == 0xfade0b01,
              cd.count >= 44, try cd.number(0, big: true) == 0xfade0c02,
              cd[36] == 32, cd[37] == 2, cd[39] == 12 else { throw SigningError.signature }
        let hashes = try cd.number(16, big: true), pages = try cd.number(28, big: true)
        let limit = try cd.number(32, big: true)
        guard limit == range.lowerBound, pages == (limit + 4095)/4096,
              hashes + 32*pages <= cd.count else { throw SigningError.signature }
        for i in 0..<pages {
            let digest = SHA256.hash(data: file[i*4096..<min(limit,(i+1)*4096)])
            let pos = hashes + 32*i
            guard cd[pos..<pos+32].elementsEqual(digest) else { throw SigningError.signature }
        }
        let special = try cd.number(24, big: true)
        guard hashes >= 44 + special*32 else { throw SigningError.signature }
        if let bundle {
            slots[1] = try Data(contentsOf: bundle.appendingPathComponent("Info.plist"))
            slots[3] = try Data(contentsOf: bundle.appendingPathComponent("_CodeSignature/CodeResources"))
        }
        for (slot,value) in slots where (1...7).contains(slot) {
            let pos = hashes - slot*32
            guard slot <= special, cd[pos..<pos+32].elementsEqual(SHA256.hash(data: value))
            else { throw SigningError.signature }
        }
        let valid = wrapper.withUnsafeBytes { (s: UnsafeRawBufferPointer) in
            cd.withUnsafeBytes { (c: UnsafeRawBufferPointer) in
                parcel_cms(s.bindMemory(to: UInt8.self).baseAddress!.advanced(by: 8), s.count-8,
                           c.bindMemory(to: UInt8.self).baseAddress!, c.count, certificate.path)
            }
        }
        guard valid else { throw SigningError.signature }
    }
}

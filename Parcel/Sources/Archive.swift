import Foundation
import Compression
#if canImport(zlib)
import zlib
#endif

extension Data {
    func number(_ offset: Int, _ width: Int = 4, big: Bool = false) throws -> Int {
        guard offset >= 0, offset <= count - width else { throw Issue.broken }
        var value = 0
        for i in 0..<width {
            value = value << 8 | Int(self[startIndex + offset + (big ? i : width - i - 1)])
        }
        return value
    }
}

struct IPAZip {
    struct Item {
        let path: String
        let range: Range<Int>
        let size: Int
        let method: Int
        let crc: Int
    }
    let bytes: Data
    let items: [Item]
    static let crcTable: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c >> 1) ^ (c & 1 == 1 ? 0xedb88320 : 0) }
        return c
    }

    init(_ data: Data) throws {
        try ImportBound.archive.check(data.count)
        bytes = data
        guard data.count >= 22 else { throw Issue.broken }
        func read(_ p: Int, _ n: Int = 4) throws -> Int { try data.number(p, n) }
        var end = data.count - 22
        let low = max(0, end - 65535)
        while end >= low {
            if try read(end) == 0x06054b50, try read(end+20,2) + end + 22 == data.count { break }
            end -= 1
        }
        guard end >= low else { throw Issue.broken }
        let count = try read(end+10,2)
        guard try read(end+4) == 0, try read(end+8,2) == count, count < 65535 else { throw Issue.format }
        let directory = try read(end+16)
        guard try directory + read(end+12) == end else { throw Issue.broken }
        var cursor = directory
        var found = [Item]()
        var paths = Set<String>()
        var total = 0
        var spans = [Range<Int>]()
        for _ in 0..<count {
            guard try read(cursor) == 0x02014b50 else { throw Issue.broken }
            let flags = try read(cursor+8,2), method = try read(cursor+10,2)
            let packed = try read(cursor+20), size = try read(cursor+24)
            let length = try read(cursor+28,2), local = try read(cursor+42)
            if flags & 0x41 != 0 || method == 99 { throw Issue.encrypted }
            guard [0,8].contains(method), try read(cursor+38) >> 28 != 10,
                  try read(cursor+34,2) == 0 else { throw Issue.format }
            total += size
            guard packed != 0xffffffff, size != 0xffffffff, local != 0xffffffff else { throw Issue.format }
            try ImportBound.path.check(length)
            try ImportBound.expanded.check(total)
            let name = cursor+46
            guard name+length <= end, try read(local) == 0x04034b50,
                  try read(local+6,2) == flags, try read(local+8,2) == method,
                  try read(local+26,2) == length else { throw Issue.broken }
            let start = try local+30+length+read(local+28,2)
            guard start+packed <= directory,
                  data[name..<name+length].elementsEqual(data[local+30..<local+30+length]),
                  let path = String(data: data[name..<name+length], encoding: .utf8),
                  !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\"),
                  !path.contains("\0"), !path.split(separator: "/").contains(".."),
                  paths.insert(path).inserted else { throw Issue.broken }
            try ImportBound.member.check(size, file: path)
            let crc = try read(cursor+16)
            if flags & 8 == 0 {
                guard try read(local+14) == crc, try read(local+18) == packed,
                      try read(local+22) == size else { throw Issue.broken }
            }
            spans.append(local..<start+packed)
            found.append(Item(path: path, range: start..<start+packed, size: size, method: method, crc: crc))
            cursor = try name+length+read(cursor+30,2)+read(cursor+32,2)
        }
        guard cursor == end else { throw Issue.broken }
        var previous = 0
        for span in spans.sorted(by: { $0.lowerBound < $1.lowerBound }) {
            guard span.lowerBound >= previous else { throw Issue.broken }
            previous = span.upperBound
        }
        items = found
    }

    // No archive paths are written to disk. Retain only the requested prefix.
    func check(_ item: Item, retain: Int) throws -> Data {
        var output = Data()
        var crc = UInt32.max
        var actual = 0
        func consume(_ block: UnsafeBufferPointer<UInt8>) throws {
            actual += block.count
            guard actual <= item.size else { throw Issue.broken }
            #if canImport(zlib)
            if let address = block.baseAddress, !block.isEmpty {
                let next = zlib.crc32(numericCast(~crc), address, numericCast(block.count))
                crc = ~UInt32(truncatingIfNeeded: next)
            }
            #else
            for byte in block {
                crc = (crc >> 8) ^ Self.crcTable[Int((crc ^ UInt32(byte)) & 255)]
            }
            #endif
            if output.count < retain { output.append(contentsOf: block.prefix(retain-output.count)) }
        }
        try bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let src = raw.bindMemory(to: UInt8.self)
            guard let base = src.baseAddress else { throw Issue.broken }
            let pointer = base.advanced(by: item.range.lowerBound)
            if item.method == 0 {
                for offset in stride(from: 0, to: item.range.count, by: 65536) {
                    let length = min(65536, item.range.count - offset)
                    try consume(UnsafeBufferPointer(start: pointer.advanced(by: offset), count: length))
                }
                return
            }
            let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: 65536)
            defer { buffer.deallocate() }
            var stream = compression_stream(dst_ptr: buffer, dst_size: 0, src_ptr: pointer, src_size: 0, state: nil)
            guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else { throw Issue.broken }
            defer { compression_stream_destroy(&stream) }
            stream.src_ptr = pointer
            stream.src_size = item.range.count
            while true {
                let before = stream.src_size
                stream.dst_ptr = buffer
                stream.dst_size = 65536
                let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let written = 65536-stream.dst_size
                try consume(UnsafeBufferPointer(start: buffer, count: written))
                if status == COMPRESSION_STATUS_END {
                    guard stream.src_size == 0 else { throw Issue.broken }
                    break
                }
                guard status == COMPRESSION_STATUS_OK, written > 0 || stream.src_size < before else { throw Issue.broken }
            }
        }
        guard actual == item.size, Int(~crc) == item.crc else { throw Issue.broken }
        return output
    }
}

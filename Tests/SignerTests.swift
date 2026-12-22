import Foundation
import XCTest
@testable import Parcel

final class SignerTests: XCTestCase {
    func testExpiry() {
        let now = Date()
        let id = SigningIdentity(id: UUID(), name: "Test", expiry: now, certificate: Data())
        XCTAssertEqual(id.remaining(at: now),0)
        XCTAssertEqual(id.remaining(at: now.addingTimeInterval(-10)),10)
    }

    func testHostDeviceRequiresUniqueEvidence() {
        XCTAssertNil(ProfileImporter.soleDevice(nil))
        XCTAssertNil(ProfileImporter.soleDevice([]))
        XCTAssertNil(ProfileImporter.soleDevice([""]))
        XCTAssertNil(ProfileImporter.soleDevice(["A", "B"]))
        XCTAssertEqual(ProfileImporter.soleDevice(["A"]), "A")
    }

    func testDeviceRules() throws {
        let id = SigningIdentity(id: UUID(),name: "Test",expiry: .distantFuture,certificate: Data())
        func profile(_ list: [String]?, _ target: String?) -> SigningProfile {
            SigningProfile(raw: Data(),entitlements: Data(),bundleIdentifier: "app",
                devices: list,allDevices: list == nil,certificates: [Data()],expiry: .distantFuture,targetUDID: target)
        }
        XCTAssertNoThrow(try profile(nil,nil).validate("app",identity: id))
        XCTAssertNoThrow(try profile(["ABC"],"abc").validate("app",identity: id))
        XCTAssertThrowsError(try profile(["ABC"],nil).validate("app",identity: id)) {
            XCTAssertEqual($0 as? SigningError,.missingDeviceIdentifier)
        }
    }

    func testMismatch() {
        let id = SigningIdentity(id: UUID(), name: "Test", expiry: .distantFuture, certificate: Data())
        let p = SigningProfile(raw: Data(), entitlements: Data(), bundleIdentifier: "org.example.app",
            devices: ["A"], allDevices: false, certificates: [Data()], expiry: .distantFuture, targetUDID: "B")
        XCTAssertThrowsError(try p.validate("org.example.other", identity: id)) {
            XCTAssertEqual($0 as? SigningError,.bundleMismatch)
        }
        XCTAssertThrowsError(try p.validate(p.bundleIdentifier, identity: id)) {
            XCTAssertEqual($0 as? SigningError,.deviceMismatch("B"))
        }
    }

    private func fixture(_ name: String) throws -> URL {
        let url = try XCTUnwrap(Bundle(for: SignerTests.self).resourceURL)
            .appendingPathComponent("Fixtures").appendingPathComponent(name)
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path), name)
        return url
    }

    func testResignUnsignedIPA() async throws { try await check("fixture.ipa", count: 1) }
    func testAllFatSlices() async throws { try await check("fat.ipa", count: 2) }

    private func check(_ name: String, count: Int) async throws {
        let udid = "00008110-0000000000000001"
        let ipa = try fixture(name)
        let profile = try ProfileImporter.import(fixture("fixture.mobileprovision"))
        XCTAssertEqual(profile.devices, [udid])
        XCTAssertEqual(profile.targetUDID, udid)
        let wrong = try ProfileImporter.import(fixture("other.mobileprovision"))
        let password = try String(contentsOf: fixture("fixture.password"), encoding: .utf8)
            .trimmingCharacters(in: .newlines)
        let identity = try await IdentityStore.shared.importP12(fixture("fixture.p12"), password: password)
        let out = try await Signer.sign(ipa: ipa, identity: identity, profile: profile, mode: .cms, adHoc: false)
        defer { try? FileManager.default.removeItem(at: out) }
        let root = try XCTUnwrap(BundleWalker.walk(out).last)
        XCTAssertEqual(root.identifier,profile.bundleIdentifier)
        XCTAssertEqual(try Data(contentsOf: out.appendingPathComponent("embedded.mobileprovision")),profile.raw)
        try withScratch { dir in
            let leaf = dir.appendingPathComponent("leaf")
            try identity.certificate.write(to: leaf)
            try MachO.verifySignature(root.executable,certificate: leaf,bundle: out)
            let ipaOut = dir.appendingPathComponent("Signed.ipa")
            try IPAExport.write(out, to: ipaOut)
            let unpacked = try BundleWalker.extract(ipaOut, into: dir)
            let roundTrip = try XCTUnwrap(BundleWalker.walk(unpacked).last)
            XCTAssertEqual(roundTrip.identifier, profile.bundleIdentifier)
            XCTAssertEqual(try Data(contentsOf: unpacked.appendingPathComponent("embedded.mobileprovision")), profile.raw)
            try MachO.verifySignature(roundTrip.executable, certificate: leaf, bundle: unpacked)
            let data = try Data(contentsOf: root.executable)
            let slices = try Universal(data).slices
            XCTAssertEqual(slices.count,count)
            for slice in slices {
                var changed = data
                changed[slice.range.lowerBound + 24] ^= 1
                let copy = dir.appendingPathComponent("altered")
                try changed.write(to: copy)
                XCTAssertThrowsError(try MachO.verifySignature(copy,certificate: leaf,bundle: out))
            }
        }
        do {
            let unexpected = try await Signer.sign(ipa: ipa,identity: identity,profile: wrong,mode: .cms,adHoc: false)
            try? FileManager.default.removeItem(at: unexpected)
            XCTFail("Accepted mismatched profile")
        } catch { XCTAssertEqual(error,.bundleMismatch) }
    }

    func testOverlapRejected() throws {
        let zip = try IPAZip(Data(contentsOf: fixture("fat.ipa")))
        let item = try XCTUnwrap(zip.items.first { $0.path.hasSuffix("/Fixture") })
        var bytes = try zip.check(item,retain: item.size)
        let offset = bytes.subdata(in: 16..<20)
        bytes.replaceSubrange(36..<40, with: offset)
        XCTAssertThrowsError(try Universal(bytes))
    }

    func testGTokIntegration() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["GTOK_IPA"], let profilePath = env["PROFILE"],
              let key = env["P12"], let password = env["P12_PASSWORD"] else {
            throw XCTSkip("Optional GTok integration assets are absent")
        }
        let p = try ProfileImporter.import(URL(fileURLWithPath: profilePath))
        let identity = try await IdentityStore.shared.importP12(URL(fileURLWithPath: key),password: password)
        let extra = try (env["EXTENSION_PROFILES"] ?? "").split(separator: ":").map {
            try ProfileImporter.import(URL(fileURLWithPath: String($0)))
        }
        let output = try await Signer.sign(ipa: URL(fileURLWithPath: path),identity: identity,
            profile: p,mode: .cms,adHoc: false,extensions: extra)
        defer { try? FileManager.default.removeItem(at: output) }
        XCTAssertEqual(try BundleWalker.walk(output).last?.identifier,p.bundleIdentifier)
    }
}

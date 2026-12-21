import Foundation
import Security
import SwiftUI

actor IdentityStore {
    static let shared = IdentityStore()
    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "Parcel.signing.v1"]
    }

    func identities() throws -> [SigningIdentity] {
        var q = query
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        q[kSecReturnAttributes as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &value)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = value as? [[String: Any]] else {
            throw SigningError.keychain(status)
        }
        return try rows.map {
            guard let data = $0[kSecAttrGeneric as String] as? Data else { throw SigningError.identity }
            return try JSONDecoder().decode(SigningIdentity.self, from: data)
        }
    }

    func secret(_ identity: SigningIdentity) throws -> SigningSecret {
        var q = query
        q[kSecAttrAccount as String] = identity.id.uuidString
        q[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &value)
        guard status == errSecSuccess, let data = value as? Data else { throw SigningError.keychain(status) }
        let result = try JSONDecoder().decode(SigningSecret.self, from: data)
        guard result.identity.certificate == identity.certificate else { throw SigningError.identity }
        return result
    }

    func importP12(_ url: URL, password: String) throws -> SigningIdentity {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return try importP12(Data(contentsOf: url), password: password)
    }

    func importP12(_ data: Data, password: String) throws -> SigningIdentity {
        try withScratch { dir in
            let key = dir.appendingPathComponent("key.p12")
            let leaf = dir.appendingPathComponent("leaf.der")
            try data.write(to: key, options: .completeFileProtection)
            var end = 0.0
            guard !password.utf8.contains(0), parcel_identity(key.path,password,leaf.path,&end),
                  let cert = SecCertificateCreateWithData(nil, try Data(contentsOf: leaf) as CFData),
                  let name = SecCertificateCopySubjectSummary(cert) else { throw SigningError.identity }
            let id = SigningIdentity(id: UUID(), name: name as String,
                expiry: Date(timeIntervalSince1970: end), certificate: SecCertificateCopyData(cert) as Data)
            guard !id.expired else { throw SigningError.expired }
            var q = query
            q[kSecAttrAccount as String] = id.id.uuidString
            q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            q[kSecAttrGeneric as String] = try JSONEncoder().encode(id)
            q[kSecValueData as String] = try JSONEncoder().encode(SigningSecret(identity: id, p12: data, password: password))
            let status = SecItemAdd(q as CFDictionary, nil)
            guard status == errSecSuccess else { throw SigningError.keychain(status) }
            return id
        }
    }
}

struct P12Prompt: View {
    let file: URL
    let completion: (Result<SigningIdentity, Error>) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var busy = false
    var body: some View {
        Form {
            SecureField("P12 password", text: $password)
            Button("Import identity") {
                busy = true
                let input = password
                password = ""
                Task {
                    do { completion(.success(try await IdentityStore.shared.importP12(file, password: input))) }
                    catch { completion(.failure(error)) }
                    dismiss()
                }
            }.disabled(busy)
        }
    }
}

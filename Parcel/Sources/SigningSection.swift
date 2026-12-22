import SwiftUI
import UniformTypeIdentifiers

struct SigningSection: View {
    let record: Record
    private struct Import: Identifiable {
        let id = UUID()
        let file: URL
    }
    @State private var identities = [SigningIdentity]()
    @State private var selected: UUID?
    @State private var profiles = [SigningProfile]()
    @State private var picking = false
    @State private var pending: Import?
    @State private var output: URL?
    @State private var busy = false
    @State private var message = ""

    private var identity: SigningIdentity? { identities.first { $0.id == selected } }

    private func clearExport() {
        if let output { try? FileManager.default.removeItem(at: output.deletingLastPathComponent()) }
        output = nil
    }

    private func load() async {
        do {
            identities = try await IdentityStore.shared.identities()
            if selected == nil { selected = identities.first(where: { !$0.expired })?.id }
        } catch { message = error.localizedDescription }
    }

    private func importFiles(_ files: [URL]) throws {
        let keys = files.filter { ["p12","pfx"].contains($0.pathExtension.lowercased()) }
        let provisions = files.filter { $0.pathExtension.lowercased() == "mobileprovision" }
        guard keys.count <= 1, files.count == keys.count + provisions.count else {
            message = "Select one P12 and any matching mobileprovision files."
            return
        }
        if !provisions.isEmpty {
            let imported = try provisions.map { try ProfileImporter.import($0) }
            guard Set(imported.map(\.bundleIdentifier)).count == imported.count else {
                message = "Select only one profile for each bundle identifier."
                return
            }
            profiles = imported
            clearExport()
        }
        if let file = keys.first { pending = Import(file: file) }
    }

    var body: some View {
        Section {
            Button("Import P12 or provisioning profiles") { picking = true }
            if !identities.isEmpty {
                Picker("Identity", selection: $selected) {
                    Text("Choose a certificate").tag(nil as UUID?)
                    ForEach(identities) { id in
                        Text("\(id.name) · \(id.expiry.formatted(date: .abbreviated, time: .omitted))")
                            .tag(Optional(id.id))
                    }
                }.onChange(of: selected) { _,_ in clearExport() }
            }
            ForEach(profiles, id: \.bundleIdentifier) { profile in
                LabeledContent(profile.bundleIdentifier, value: profile.expiry.formatted(date: .abbreviated, time: .omitted))
            }
            if !profiles.isEmpty && !profiles.contains(where: { $0.bundleIdentifier == record.bundle }) {
                Text("Select the profile for \(record.bundle) together with any extension profiles.")
            }
            Button("Sign and package IPA") {
                guard let identity else { return }
                busy = true
                message = ""
                clearExport()
                Task {
                    defer { busy = false }
                    do {
                        output = try await IPAExport.signAndPackage(record, identity: identity, profiles: profiles)
                    } catch { message = error.localizedDescription }
                }
            }.disabled(identity?.expired != false || !profiles.contains { $0.bundleIdentifier == record.bundle })
            if busy { ProgressView("Signing and checking the IPA…") }
            if let output {
                ShareLink("Save or share signed IPA", item: output)
                Text("Transfer the IPA to a Mac. In Xcode, open Devices and Simulators, select the paired iPad and add the IPA under Installed Apps.").font(.footnote)
            }
            if !message.isEmpty { Text(message).foregroundStyle(.red) }
        } header: { Text("Sign and export") } footer: {
            Text("Use credentials for apps you own. The P12 and password are stored in this device’s Keychain. Select the main and extension profiles together.")
        }
        .disabled(busy)
        .task { await load() }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            message = ""
            do { try importFiles(result.get()) } catch { message = error.localizedDescription }
        }
        .sheet(item: $pending) { request in
            P12Prompt(file: request.file) { result in
                switch result {
                case .success(let id):
                    selected = id.id
                    Task { await load() }
                case .failure(let error): message = error.localizedDescription
                }
            }
        }
    }
}

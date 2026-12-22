import SwiftUI
import UniformTypeIdentifiers
import CoreImage
import CoreImage.CIFilterBuiltins

struct DropCopy: Transferable {
    let file: URL?
    let error: String?
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .data) { received in
            let source = received.file
            guard source.pathExtension.lowercased() == "ipa" else {
                return DropCopy(file: nil, error: Issue.file.rawValue)
            }
            let target = URL.temporaryDirectory.appendingPathComponent(UUID().uuidString+".ipa")
            do {
                let attrs = try source.resourceValues(forKeys: [.isRegularFileKey,.fileSizeKey,.isSymbolicLinkKey])
                guard attrs.isRegularFile == true, attrs.isSymbolicLink != true else { throw Issue.file }
                try ImportBound.checkSource(source, known: attrs.fileSize)
                try FileManager.default.copyItem(at: source,to: target)
                return DropCopy(file: target,error: nil)
            } catch { return DropCopy(file: nil,error: error.localizedDescription) }
        }
    }
}

@main
struct Parcel: App {
    var body: some Scene { WindowGroup { LibraryView() } }
}

struct LibraryView: View {
    @State private var rejectedUDID = ""
    @State private var showDeviceError = false
    @State private var records = [Record]()
    @State private var search = ""
    @State private var kind: Kind?
    @State private var sort = W.latest
    @State private var picker = false
    @State private var running = 0
    @State private var report = [String]()
    @State private var showReport = false
    @State private var deleting: Record?
    @State private var targeted = false

    var filtered: [Record] {
        records.filter {
            (kind == nil || kind == $0.kind) &&
            (search.isEmpty || ($0.name+" "+$0.bundle).localizedCaseInsensitiveContains(search))
        }.sorted {
            if sort == W.name { return $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            if sort == W.expiry { return ($0.expires ?? .distantFuture) < ($1.expires ?? .distantFuture) }
            return $0.added > $1.added
        }
    }

    func notify(_ messages: [String]) {
        report = messages + report
        showReport = true
    }

    func enqueue(_ urls: [URL], temporary: Bool = false, errors: [String] = []) {
        running += 1
        Task {
            defer { running -= 1 }
            var lines = errors
            var count = 0
            for url in urls {
                defer { if temporary { try? FileManager.default.removeItem(at: url) } }
                do {
                    let record = try await Vault.shared.store(url)
                    if !records.contains(where: { $0.id == record.id }) { records.append(record) }
                    count += 1
                    lines.append(([record.name] + record.issues(Date()).map(\.rawValue)).joined(separator: " — "))
                } catch { lines.append(url.lastPathComponent+" — "+error.localizedDescription) }
            }
            notify([W.summary(count,urls.count+errors.count)] + lines)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if running > 0 { ProgressView(W.preparing) }
                ForEach(filtered) { record in
                    NavigationLink { Details(record: record) } label: {
                        AppRow(record: record)
                    }
                    .swipeActions {
                        Button(W.remove,role: .destructive) { deleting = record }
                    }
                    .contextMenu {
                        ShareLink(W.share,item: record.ipa)
                        Button(W.remove,role: .destructive) { deleting = record }
                    }
                }
            }
            .overlay {
                if filtered.isEmpty && running == 0 {
                    ContentUnavailableView(records.isEmpty ? W.empty : W.noHits, systemImage: "shippingbox")
                        .allowsHitTesting(false)
                }
            }
            .overlay { if targeted { RoundedRectangle(cornerRadius: 18).stroke(.blue,lineWidth: 4).allowsHitTesting(false) } }
            .dropDestination(for: DropCopy.self) { copies, _ in
                enqueue(copies.compactMap(\.file),temporary: true,errors: copies.compactMap(\.error))
                return !copies.isEmpty
            } isTargeted: { targeted = $0 }
            .navigationTitle(W.title)
            .searchable(text: $search,prompt: W.search)
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Menu {
                        Picker(W.sort,selection: $sort) {
                            ForEach([W.latest,W.name,W.expiry],id: \.self) { Text($0).tag($0) }
                        }
                        Picker(W.filter,selection: $kind) {
                            Text(W.all).tag(nil as Kind?)
                            ForEach(Kind.allCases) { Text($0.rawValue).tag(Optional($0)) }
                        }
                    } label: { Label(W.filter,systemImage: "line.3.horizontal.decrease.circle") }
                    Button { showReport = true } label: { Label(W.report,systemImage: "clock") }
                    Button { picker = true } label: { Label(W.add,systemImage: "plus") }
                }
            }
            .fileImporter(isPresented: $picker,allowedContentTypes: [.data],allowsMultipleSelection: true) { result in
                switch result {
                case .success(let urls): enqueue(urls)
                case .failure(let error): notify([error.localizedDescription])
                }
            }
            .confirmationDialog(W.remove,isPresented: Binding(get: { deleting != nil },set: { if !$0 { deleting = nil } }),presenting: deleting) { record in
                Button(W.remove,role: .destructive) {
                    Task {
                        do {
                            try await Vault.shared.remove(record)
                            records.removeAll { $0.id == record.id }
                        } catch { notify([error.localizedDescription]) }
                    }
                }
                Button(W.cancel,role: .cancel) {}
            } message: { Text($0.name) }
            .onReceive(NotificationCenter.default.publisher(for: .parcelDeviceMismatch)) { notice in
                guard let udid = notice.object as? String else { return }
                rejectedUDID = udid
                showDeviceError = true
            }
            .alert("Device missing from profile", isPresented: $showDeviceError) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("Signing stopped. The provisioning profile does not list UDID \(rejectedUDID).")
            }
            .sheet(isPresented: $showReport) {
                NavigationStack {
                    List(report.indices,id: \.self) { Text(report[$0]) }
                        .navigationTitle(W.report)
                        .toolbar { Button(W.close) { showReport = false } }
                }
            }
        }
        .onOpenURL { enqueue([$0]) }
        .task {
            do {
                let (saved,errors) = try await Vault.shared.load()
                for record in saved where !records.contains(where: { $0.id == record.id }) { records.append(record) }
                if !errors.isEmpty { notify(errors) }
            } catch { notify([error.localizedDescription]) }
        }
    }
}

struct AppRow: View {
    let record: Record
    var body: some View {
        HStack(alignment: .top,spacing: 14) {
            Group {
                if let image = UIImage(contentsOfFile: record.icon.path) {
                    Image(uiImage: image).resizable().scaledToFit()
                } else { Image(systemName: "shippingbox").font(.largeTitle) }
            }
            .frame(width: 60,height: 60).clipShape(RoundedRectangle(cornerRadius: 13)).accessibilityHidden(true)
            VStack(alignment: .leading,spacing: 5) {
                Text(record.name).font(.headline)
                Text(record.bundle).foregroundStyle(.secondary)
                Text(record.version+" ("+record.build+")")
                Text(record.kind.rawValue).font(.caption.bold()).padding(5).background(.blue.opacity(0.13),in: Capsule())
                TimelineView(.periodic(from: .now,by: 60)) { context in
                    VStack(alignment: .leading) {
                        if let expiry = record.expires {
                            Text(expiry.formatted(date: .abbreviated,time: .shortened))
                            if expiry > context.date {
                                Text(W.days(Int(ceil(expiry.timeIntervalSince(context.date)/86400))))
                            }
                        } else { Text(W.unknown) }
                        ForEach(record.issues(context.date),id: \.rawValue) { issue in
                            Label(issue.rawValue,systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                        }
                    }.font(.footnote)
                }
            }
        }.padding(.vertical,6).accessibilityElement(children: .combine)
    }
}

struct Details: View {
    let record: Record
    @State private var address = ""
    @State private var distribution: Distribution?
    @State private var qr: UIImage?
    @State private var message = ""
    @Environment(\.openURL) private var openURL

    func generate() {
        distribution = nil
        qr = nil
        message = ""
        do {
            let output = try Distribution(record,address: address)
            distribution = output
            let filter = CIFilter.qrCodeGenerator()
            filter.message = Data(output.link.absoluteString.utf8)
            filter.correctionLevel = "M"
            guard let image = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8,y: 8)),
                  let cg = CIContext().createCGImage(image,from: image.extent) else { throw Issue.qr }
            qr = UIImage(cgImage: cg)
        } catch { message = error.localizedDescription }
    }

    var body: some View {
        Form {
            Section {
                AppRow(record: record)
                if let minimum = record.minimum { LabeledContent(W.minimum,value: minimum) }
                Text(W.note).font(.footnote)
                ShareLink(W.share,item: record.ipa)
            }
            SigningSection(record: record)
            Section(W.export) {
                Text(W.guidance)
                if record.issues(Date()).contains(where: { $0 != .soon }) {
                    Text(W.notReady)
                } else {
                    TextField(W.address,text: $address)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        .accessibilityLabel(W.address)
                        .onChange(of: address) { _,_ in distribution = nil; qr = nil; message = "" }
                    Button(W.build,action: generate)
                    if let output = distribution {
                        ShareLink(W.manifest,item: output.manifest)
                        ShareLink(W.package,item: record.ipa)
                        if output.icon { ShareLink(W.icon,item: record.icon) }
                        else { Text(W.noIcon) }
                        Text(output.link.absoluteString).font(.caption.monospaced()).textSelection(.enabled)
                        if let qr {
                            Image(uiImage: qr).interpolation(.none).resizable().scaledToFit()
                                .frame(maxWidth: 320).padding(28).background(.white).accessibilityLabel(W.code)
                        }
                        Button(W.install) {
                            if let issue = record.issues(Date()).first(where: { $0 != .soon }) {
                                message = issue.rawValue
                            } else {
                                openURL(output.link) { accepted in
                                    if !accepted { message = W.openFailed }
                                }
                            }
                        }
                    }
                }
                if !message.isEmpty { Text(message).foregroundStyle(.red) }
            }
        }.navigationTitle(W.details)
    }
}

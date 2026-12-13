import AppCore
import AppKit
import SwiftUI

struct VaultView: View {
    @Bindable var model: AppModel
    let openCreate: () -> Void
    let goSend: () -> Void

    var body: some View {
        switch model.lockState {
        case .noFolder: WelcomeView(model: model, openCreate: openCreate)
        case .locked, .unlocking: LockScreen(model: model, openCreate: openCreate)
        case .unlocked: VaultBrowser(model: model, goSend: goSend)
        }
    }
}

// MARK: Unlocked

struct VaultBrowser: View {
    @Bindable var model: AppModel
    let goSend: () -> Void
    /// Row ids: a file's id, or `VaultRow.folderID(path)` for a folder row.
    @State private var selection = Set<String>()
    @State private var query = ""
    @State private var targeted = false
    @State private var confirmOpen: FileEntry?
    @State private var confirmDelete: FileEntry?
    /// The folder being browsed ("" = the top of the vault). A search shows matches from every folder.
    @State private var folder = ""
    @AppStorage(Prefs.hideConnectHint) private var hideConnectHint = false

    private var visible: [FileEntry] {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return FolderTree.files(in: folder, of: model.entries) }
        return model.entries.filter { $0.name.localizedCaseInsensitiveContains(q) || $0.dir.localizedCaseInsensitiveContains(q) }
    }

    private var searching: Bool { !query.trimmingCharacters(in: .whitespaces).isEmpty }

    /// The table's rows: the subfolders of the folder being browsed, then its files. A search lists files only.
    private var rows: [VaultRow] {
        let files = visible.map(VaultRow.file)
        guard !searching else { return files }
        return FolderTree.children(of: folder, in: model.entries).map(VaultRow.folder) + files
    }

    private var chosen: [FileEntry] { visible.filter { selection.contains($0.id) } }

    private var subtitle: String {
        let n = model.entries.count
        if n == 0 { return "Empty. Suspiciously tidy." }
        let size = ByteCountFormatter.string(fromByteCount: model.entries.reduce(0) { $0 + $1.size }, countStyle: .file)
        return "\(n) \(plural(n, "file", "files")) · \(size), all encrypted."
    }

    var body: some View {
        let shown = rows
        let arrived = model.arrivedIDs
        VStack(alignment: .leading, spacing: 12) {
            PaneHeader(mood: model.busy || model.adding || model.pullRunning ? .working : .smitten, title: "Your vault",
                       subtitle: subtitle, sparkle: model.addItems.filter { $0.state == .sent }.count + arrived.count) {
                HStack(spacing: 8) {
                    if model.serverConfigured { inboxButton }
                    Button { FilePanels.addToVault(model) } label: { Label("Add files…", systemImage: "plus") }
                        .buttonStyle(.chunkyPrimary).disabled(model.adding)
                }
                .lineLimit(1)
                .fixedSize()   // buttons keep one line; the title side gives way instead
            }
            banners
            if !model.addItems.isEmpty { addingList }
            folderBar
            table(shown, arrived: arrived)
            selectionBar
        }
        .padding(20)
        .overlay { if targeted { DropHint(title: "Drop to add it").padding(10) } }
        .animation(.snappy(duration: 0.18), value: targeted)
        .animation(.snappy(duration: 0.18), value: selection.isEmpty)
        .dropDestination(for: URL.self) { urls, _ in
            model.addToVault(urls: urls.filter { $0.isFileURL })
            return true
        } isTargeted: { targeted = $0 }
        .searchable(text: $query, placement: .toolbar, prompt: "Search names and folders")
        .onChange(of: query) { _, _ in selection = selection.intersection(Set(rows.map(\.id))) }
        .onChange(of: folder) { _, _ in selection = selection.intersection(Set(rows.map(\.id))) }
        .onChange(of: model.entries) { _, e in if !FolderTree.exists(folder, in: e) { folder = "" } }
        .onChange(of: model.adding) { _, _ in clearWhenSealed() }
        .onAppear { clearWhenSealed() }
        .alert("Open in the default app?", isPresented: Binding(get: { confirmOpen != nil }, set: { if !$0 { confirmOpen = nil } }),
               presenting: confirmOpen) { e in
            Button("Open in Default App") { openExternally(e) }
            Button("Open, and Don’t Ask Until I Lock") { model.skipOpenWarningUntilLock(); openExternally(e) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("This writes a temporary decrypted copy to disk, under a random name, deleted when you lock or quit. The other app and macOS can keep traces after you lock: the file’s type in the app’s recent list, a thumbnail of its contents in the macOS preview cache, and anything the app saves itself. Open shows the file in this app and leaves none of these.")
        }
        .alert("Delete file from the vault?", isPresented: Binding(
            get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } }),
            presenting: confirmDelete) { entry in
                Button("Delete", role: .destructive) { Task { await model.delete(entry) } }
                Button("Cancel", role: .cancel) {}
            } message: { entry in
                Text("Delete \(entry.name)? Google Drive and Dropbox trash and version history can keep encrypted copies.")
            }
    }

    /// After a vault is made: the optional next step, once, until it is done or dismissed.
    private var connectHint: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "tray.and.arrow.down.fill").foregroundStyle(Theme.grape)
            Text("Connect an inbox server (optional): your phone and other Macs can then send files that land in this vault.")
                .label(.callout, weight: .medium).foregroundStyle(Theme.ink)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Connect…", action: goSend).buttonStyle(.chunkySmall)
            Button { hideConnectHint = true } label: { Image(systemName: "xmark").font(.system(size: 11, weight: .bold)) }
                .buttonStyle(.plain).foregroundStyle(Theme.inkSoft).help("Hide").accessibilityLabel("Hide")
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .background(Theme.grape.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Theme.grape.opacity(0.6), lineWidth: 2))
    }

    // MARK: Inbox

    private var inboxButton: some View {
        Button { Task { await model.pullAndRefresh() } } label: {
            HStack(spacing: 6) {
                if model.pullRunning { ProgressView().controlSize(.small) } else { Image(systemName: "tray.and.arrow.down.fill") }
                Text(model.pullRunning ? "Checking…" : "Check inbox")
            }
        }
        .buttonStyle(.chunky).disabled(model.pullRunning)
        .help(model.inboxWatching
              ? "New files come in by themselves while the vault is unlocked. Check now and refresh the list (⇧⌘I)"
              : "Bring in files waiting on your server and refresh the list (⇧⌘I)")
    }

    /// One summary for the last pull, with the details a click away.
    @ViewBuilder private var inboxBanner: some View {
        if let m = model.pullMessage {
            Banner(kind: .error, text: m, actionTitle: model.pullRunning ? nil : "Try again") {
                Task { await model.pullAndRefresh() }
            }
        } else if model.pullSummary != nil {
            let items = model.pullItems
            let added = items.filter { $0.kind == .ingested }.count
            let trouble = items.filter { $0.kind != .ingested && $0.kind != .alreadyIngested && $0.kind != .replay }
            // Only good news goes away by itself; a pull with trouble stays until the next one.
            if !trouble.isEmpty || (added > 0 && !model.pullNoticeShown) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Banner(kind: trouble.isEmpty ? .success : .warn, text: inboxText(added: added, trouble: trouble))
                    if !trouble.isEmpty { PullDetails(items: items) }
                }
                .transition(.opacity)
                .task(id: model.pullSummary) {
                    guard trouble.isEmpty else { return }
                    try? await Task.sleep(nanoseconds: 6_000_000_000)
                    guard !Task.isCancelled else { return }
                    withAnimation(.snappy(duration: 0.25)) { model.pullNoticeShown = true }
                }
            }
        }
    }

    private func inboxText(added: Int, trouble: [PullItem]) -> String {
        var s = added > 0 ? "\(added) new \(plural(added, "file", "files")) arrived from your inbox, marked new in the list." : "Nothing new in your inbox."
        guard !trouble.isEmpty else { return s }
        s += " \(trouble.count) couldn't be brought in and \(plural(trouble.count, "was", "were")) left on the server"
        // Say why, and what to do, for the reasons a person can act on.
        let kinds = Set(trouble.map(\.kind))
        if kinds == [.revokedDevice] {
            s += ": the device that sent \(plural(trouble.count, "it", "them")) has been revoked in this vault. Pair it again (Settings → Devices) and send again; these files will never be accepted."
        } else if kinds == [.unknownDevice] {
            s += ": the device that sent \(plural(trouble.count, "it", "them")) is not paired with this vault (it may be paired with another vault). Pair it again from Settings → Devices and send again."
        } else if kinds == [.notAuthentic] {
            s += ": \(plural(trouble.count, "it is", "they are")) not authentic (damaged, or not sealed by a device of this vault)."
        } else {
            s += ". Details shows why."
        }
        return s
    }

    // MARK: Banners and progress

    @ViewBuilder private var banners: some View {
        if !model.serverConfigured && !hideConnectHint { connectHint }
        inboxBanner
        verifyBanner
        if model.listingProblems > 0 && model.verifyReport == nil {
            Banner(kind: .warn, text: "\(model.listingProblems) \(plural(model.listingProblems, "file has a problem", "files have problems")). Verify the vault to check every file.",
                   actionTitle: model.verifying ? nil : "Verify now") { Task { await model.verifyVault() } }
        }
        if model.listingStale { Banner(kind: .info, text: "The list may be out of date.", actionTitle: "Refresh") { Task { await model.rebuildListing() } } }
        ForEach(model.addNotes, id: \.self) { Banner(kind: .info, text: $0) }
        if let m = model.vaultMessage { Banner(kind: .error, text: m) }
        if let m = model.openMessage {
            Banner(kind: .warn, text: m, actionTitle: model.exportOffer == nil ? nil : "Export…",
                   action: { if let e = model.exportOffer { export([e]) } })
        }
        if let m = model.exportMessage {
            Banner(kind: .success, text: m,
                   actionTitle: model.exportFolder == nil ? nil : "Show in Finder",
                   action: { if let f = model.exportFolder { NSWorkspace.shared.open(URL(fileURLWithPath: f)) } })
        }
    }

    /// The result of the last Verify. File names are not shown; `ndes verify` in Terminal lists them.
    @ViewBuilder private var verifyBanner: some View {
        if model.verifying {
            Banner(kind: .info, text: "Checking every file in the vault. This reads all of them, so it can take a while.")
        } else if let r = model.verifyReport {
            let n = r.objects + r.stateRecords
            if r.clean {
                Banner(kind: .success, text: "Checked \(n) \(plural(n, "vault entry", "vault entries")). All are intact and authentic."
                       + (r.warnings > 0 ? " \(r.warnings) \(plural(r.warnings, "note", "notes")) (run `ndes verify` in Terminal)." : ""))
            } else {
                Banner(kind: .error, text: "Verify reported \(r.problems) \(plural(r.problems, "problem", "problems")). Run `ndes verify` in Terminal to see which, and keep a backup copy.")
            }
        } else if let m = model.verifyMessage {
            Banner(kind: .error, text: m)
        }
    }

    // MARK: Folders

    /// Where you are, inside a folder. The folders themselves are rows in the table. Hidden while searching.
    @ViewBuilder private var folderBar: some View {
        if !searching, !folder.isEmpty {
            HStack(spacing: 6) {
                Button { folder = "" } label: { Label("Vault", systemImage: "archivebox") }
                    .buttonStyle(.chunkyQuietSmall)
                ForEach(FolderTree.crumbs(folder)) { c in
                    Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(Theme.inkSoft)
                    Button { folder = c.path } label: { Text(verbatim: c.name) }
                        .buttonStyle(.chunkyQuietSmall).disabled(c.path == folder)
                }
                Spacer()
                Button { folder = FolderTree.parent(of: folder) } label: { Label("Up", systemImage: "arrow.up") }
                    .buttonStyle(.chunkyQuietSmall).keyboardShortcut(.upArrow, modifiers: .command)
                    .help("Go up one folder (⌘↑)")
            }
        }
    }

    private var addingList: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Adding files").label(.callout, weight: .bold).foregroundStyle(Theme.ink)
                Spacer()
                if model.addItems.contains(where: { $0.state == .sent }) {
                    Button("Clear finished") { model.clearAddFinished() }.buttonStyle(.chunkyQuietSmall)
                }
            }
            // As tall as its rows (about 44 pt each), up to four rows, then it scrolls.
            TransferList(items: model.addItems, activeText: "encrypting…", doneText: "encrypted")
                .frame(height: min(CGFloat(model.addItems.count) * 44, 176))
        }
        .transition(.opacity)
    }

    /// Once everything is sealed the files are in the table below, so the progress list goes away by itself.
    /// Failures stay until cleared.
    private func clearWhenSealed() {
        guard !model.adding, !model.addItems.isEmpty, model.addItems.allSatisfy({ $0.state == .sent }) else { return }
        Task {
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            guard !model.adding, model.addItems.allSatisfy({ $0.state == .sent }) else { return }
            withAnimation(.snappy(duration: 0.25)) { model.clearAddFinished() }
        }
    }

    // MARK: Table

    private func table(_ shown: [VaultRow], arrived: Set<String>) -> some View {
        Table(shown, selection: $selection) {
            TableColumn("Name") { r in
                switch r {
                case .folder(let k):
                    HStack(spacing: 8) {
                        Image(systemName: "folder.fill").font(.system(size: 16)).foregroundStyle(Theme.grape).frame(width: 20)
                        Text(verbatim: k.name).label(.body, weight: .semibold).lineLimit(1).truncationMode(.middle)
                        if newCount(in: k.path, arrived: arrived) > 0 { Pill(text: "new", tint: Theme.mint) }
                    }
                case .file(let e):
                    HStack(spacing: 8) {
                        FileGlyph(name: e.name, size: 20)
                        Text(verbatim: e.name).label(.body, weight: .semibold).lineLimit(1).truncationMode(.middle)
                        if arrived.contains(e.id) { Pill(text: "new", tint: Theme.mint) }
                    }
                }
            }
            .width(min: 150, ideal: 220)
            TableColumn("Folder") { r in
                if case .file(let e) = r { Text(verbatim: e.dir).foregroundStyle(Theme.inkSoft).lineLimit(1).truncationMode(.middle) }
            }
            .width(min: 50, ideal: 80)
            TableColumn("Size") { r in
                switch r {
                case .folder(let k): Text("\(k.fileCount) \(plural(k.fileCount, "file", "files"))").foregroundStyle(Theme.inkSoft)
                case .file(let e): Text(verbatim: ByteCountFormatter.string(fromByteCount: e.size, countStyle: .file))
                }
            }
            .width(70)
            TableColumn("Modified") { r in
                if case .file(let e) = r {
                    Text(verbatim: e.mtime.formatted(.dateTime.year().month(.abbreviated).day()))
                        .help(e.mtime.formatted(date: .complete, time: .shortened))
                }
            }
            .width(min: 90, ideal: 100)
            TableColumn("ID") { r in
                if case .file(let e) = r {
                    Text(verbatim: e.shortID).font(.system(.callout, design: .monospaced)).foregroundStyle(Theme.inkSoft)
                }
            }
            .width(72)
        }
        .scrollContentBackground(.hidden)
        .frame(minHeight: 140, idealHeight: 340)
        .background(Theme.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Theme.ink, lineWidth: 2))
        .overlay { if shown.isEmpty { emptyTable } }
        .onKeyPress(.space) {
            guard selection.count == 1, let id = selection.first else { return .ignored }
            activate(id)
            return .handled
        }
        .onKeyPress(.return) {
            guard selection.count == 1, let id = selection.first, let path = VaultRow.folderPath(id) else { return .ignored }
            folder = path
            return .handled
        }
        .contextMenu(forSelectionType: String.self) { ids in
            if ids.count == 1, let id = ids.first, let path = VaultRow.folderPath(id) {
                Button("Open") { folder = path }
            } else {
                let files = ids.filter { VaultRow.folderPath($0) == nil }
                if files.count == 1, let id = files.first {
                    Button("Open") { selection = files; openSelected() }
                    Button("Open in Default App…") { selection = files; openExternallySelected() }
                    Button("Delete…", role: .destructive) { confirmDelete = model.entries.first { $0.id == id } }
                        .disabled(model.deleting || model.busy)
                }
                if !files.isEmpty { Button("Export…") { selection = files; exportSelected() } }
            }
        } primaryAction: { ids in
            if ids.count == 1, let id = ids.first { activate(id) }
        }
    }

    /// Double-click, Space: a folder opens in place, a file in the viewer.
    private func activate(_ id: String) {
        if let path = VaultRow.folderPath(id) { folder = path; return }
        selection = [id]
        openSelected()
    }

    /// How many of the files that just arrived are in `path` or below it.
    private func newCount(in path: String, arrived: Set<String>) -> Int {
        guard !arrived.isEmpty else { return 0 }
        return model.entries.filter { arrived.contains($0.id) && ($0.dir == path || $0.dir.hasPrefix(path + "/")) }.count
    }

    private var emptyTable: some View {
        VStack(spacing: 8) {
            Aster(mood: model.entries.isEmpty ? .asleep : .oops, size: 84)
            if model.entries.isEmpty {
                Text("Nothing in here yet").display(20).foregroundStyle(Theme.ink)
                Text("Drop files anywhere in this window, or press ⌘O.").label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
            } else if !searching {
                Text("This folder is empty").display(20).foregroundStyle(Theme.ink)
            } else {
                Text("No matches").display(20).foregroundStyle(Theme.ink)
                Text(verbatim: "Nothing in the vault matches “\(query)”.").label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
            }
        }
        .padding(.top, 24)
        .allowsHitTesting(false)
    }

    /// Actions for the selection, shown only while something is selected.
    @ViewBuilder private var selectionBar: some View {
        let c = chosen
        if !c.isEmpty {
            HStack(spacing: 10) {
                Text("\(c.count) selected").label(.callout, weight: .bold).foregroundStyle(Theme.ink)
                Spacer()
                if c.count == 1 {
                    Button { openSelected() } label: { Label("Open", systemImage: "eye") }
                        .buttonStyle(.chunkySmall).disabled(model.decrypting)
                        .help("Show it in this app; nothing decrypted is written to disk (Space)")
                }
                Button { exportSelected() } label: { Label("Export…", systemImage: "square.and.arrow.up") }
                    .buttonStyle(.chunkySmall).disabled(model.exporting)
                HelpTip(title: "Open and Export",
                        text: "Open decrypts into memory and shows the file in this app; the window closes when you lock. Open in Default App (right-click) writes a temporary decrypted copy under a random name, deleted when you lock or quit; the other app and macOS can still keep a thumbnail, a recent-list entry and anything the app saves. Exported copies stay where you put them, so avoid synced or indexed folders.")
            }
            .padding(.horizontal, 12).padding(.vertical, 7)
            .sticker(radius: 12)
            .transition(.move(edge: .bottom).combined(with: .opacity))
        }
    }

    // MARK: Actions

    /// In-app viewer: decrypted into memory only.
    private func openSelected() {
        guard chosen.count == 1, let e = chosen.first else { return }
        Task { if let f = await model.openInApp(e) { ViewerWindows.shared.show(f) } }
    }

    /// Secondary: a temporary decrypted copy handed to the default app, after a warning.
    private func openExternallySelected() {
        guard chosen.count == 1, let e = chosen.first else { return }
        if model.openNeedsWarning { confirmOpen = e } else { openExternally(e) }
    }

    private func openExternally(_ e: FileEntry) {
        Task { if let url = await model.prepareOpen(e) { ExternalOpen.open(url) } }
    }

    private func exportSelected() { export(chosen) }

    private func export(_ chosen: [FileEntry]) {
        guard !chosen.isEmpty else { return }
        let p = NSOpenPanel()
        p.canChooseFiles = false; p.canChooseDirectories = true; p.canCreateDirectories = true; p.allowsMultipleSelection = false
        p.prompt = "Export here"
        p.message = "Exported files are not encrypted. Choose a folder outside the vault; avoid synced or indexed folders."
        if p.runModal() == .OK, let u = p.url { Task { await model.export(chosen, toFolder: u.path) } }
    }
}

/// What happened to each file in the last pull, for the ones that did not simply arrive.
private struct PullDetails: View {
    let items: [PullItem]
    @State private var shown = false

    var body: some View {
        Button("Details") { shown.toggle() }
            .buttonStyle(.chunkySmall)
            .popover(isPresented: $shown, arrowEdge: .bottom) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Last inbox check").label(.headline, weight: .bold).foregroundStyle(Theme.ink)
                    Text("Files are listed by id: their names stay encrypted until they are in the vault.")
                        .font(.caption).foregroundStyle(Theme.inkSoft).fixedSize(horizontal: false, vertical: true)
                    ScrollView {
                        VStack(spacing: 0) {
                            ForEach(items) { item in
                                FileRow(name: String(item.id.prefix(8)), showsIcon: false, mono: true) { pill(item.kind) }
                            }
                        }
                    }
                    .frame(maxHeight: 260)
                }
                .padding(14).frame(width: 420)
            }
    }

    @ViewBuilder private func pill(_ kind: PullKind) -> some View {
        switch kind {
        case .ingested: Pill(text: "added", icon: "checkmark", tint: Theme.mint)
        case .alreadyIngested: Pill(text: "already in the vault", icon: "tray.full", tint: Theme.inkSoft)
        case .replay: Pill(text: "deleted file replay refused", icon: "trash", tint: Theme.inkSoft)
        case .unknownDevice: Pill(text: "unregistered sender, left on server", icon: "exclamationmark.triangle.fill", tint: Theme.tomato)
        case .revokedDevice: Pill(text: "revoked sender, left on server", icon: "exclamationmark.triangle.fill", tint: Theme.tomato)
        case .notAuthentic: Pill(text: "not authentic, left on server", icon: "exclamationmark.triangle.fill", tint: Theme.tomato)
        case .conflict: Pill(text: "conflict, left on server", icon: "xmark", tint: Theme.tomato)
        case .error: Pill(text: "failed, left on server", icon: "xmark", tint: Theme.tomato)
        }
    }
}

// MARK: Transfer lists (Send queue, adding to the vault)

struct TransferList: View {
    let items: [SendItem]
    let activeText: String
    let doneText: String
    var retry: ((UUID) -> Void)?

    var body: some View {
        ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(Array(items.enumerated()), id: \.element.id) { i, item in
                    row(item)
                    if i < items.count - 1 { Divider().overlay(Theme.ink.opacity(0.12)).padding(.horizontal, 12) }
                }
            }
        }
        .sticker(radius: 14)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    @ViewBuilder private func row(_ item: SendItem) -> some View {
        switch item.state {
        case .waiting:
            FileRow(name: item.displayName) { Pill(text: "waiting", icon: "clock", tint: Theme.inkSoft) }
        case .sending:
            FileRow(name: item.displayName) { Pill(text: activeText, tint: Theme.grape, spinner: true) }
        case .sent:
            FileRow(name: item.displayName) { Pill(text: doneText, icon: "checkmark", tint: Theme.mint) }
        case .failed(let m):
            FileRow(name: item.displayName, detail: m, detailIsError: true) {
                HStack(spacing: 8) {
                    Pill(text: "failed", icon: "xmark", tint: Theme.tomato)
                    if let retry {
                        Button("Retry") { retry(item.id) }.buttonStyle(.chunkySmall)
                            .help("Sends the file again from the start. If the first try actually arrived, the vault gets a duplicate.")
                    }
                }
            }
        }
    }
}

/// A row of the vault table: a subfolder of the folder being browsed, or a file.
enum VaultRow: Identifiable, Hashable {
    case folder(FolderTree.Child)
    case file(FileEntry)

    /// File ids are hex, so a leading "/" can never collide with one.
    static func folderID(_ path: String) -> String { "/" + path }
    static func folderPath(_ id: String) -> String? { id.hasPrefix("/") ? String(id.dropFirst()) : nil }

    var id: String {
        switch self {
        case .folder(let k): Self.folderID(k.path)
        case .file(let e): e.id
        }
    }
}

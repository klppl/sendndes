// ndes-swift-tool: a minimal interop test aid for NdesCore. Not the app.
// No safety features: no temp files, no outside-the-vault checks, no
// directory handles. The passphrase is read from stdin only (one line; a
// single trailing LF is removed).
//
//   ndes-swift-tool decrypt-object <vault.json> <object-file> <out>
//   ndes-swift-tool encrypt-object <vault.json> <in> <out-object> --name N --dir D
//   ndes-swift-tool seal-inbox     <vault.json> <in> <out-inbox>  --name N --dir D [--device-id HEX]
//   ndes-swift-tool ingest-inbox   <vault.json> <inbox-file> <out-object>
//   ndes-swift-tool init           <vault-dir>
//   ndes-swift-tool unlock         <vault.json>
//   ndes-swift-tool show-meta      <vault.json> <object-file>
//   ndes-swift-tool show-keys      <vault.json>     (only with --traits NDES_TESTVECTORS)
//
// Only with --traits NDES_TESTVECTORS: decrypt-object and encrypt-object take
// --vk-stdin, which reads VK as 64 hex characters from stdin instead of a
// passphrase and opens the vault with Vault(vk:) (no Argon2), the way a File
// Provider extension would. Used to measure streaming memory.
//
// encrypt-object and seal-inbox print the new file_id (32 hex) on stdout; the
// caller moves the file to objects/<xx>/<id>.obj or names it <id>.inb.
// seal-inbox seals as the device --device-id, or else as the first unrevoked
// device (by label) in the vault's state records. ingest-inbox reads the
// state records next to vault.json, names the inbox file by its last path
// component and prints the new object id; it writes the object to
// <out-object> and moves nothing.
// For decrypt-object and show-meta, the vault root prefix
// (dirname(<vault.json>)/) is stripped if present so the path handed to
// FileID is objects/<xx>/<id>.obj.
// init writes vault.json, empty objects/ and state/ and one device record
// (label from --device-label, default mac), and prints nothing.
// show-meta prints the stored name and dir as UTF-8 hex.
// show-keys prints inbox_pub, the recovery key and VK; it exists only in
// builds with the test trait, so a normal build cannot print keys.
import Foundation
import NdesCore

func fail(_ msg: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("ndes-swift-tool: \(msg)\n".utf8))
    exit(code)
}

let usage = """
    usage: ndes-swift-tool decrypt-object <vault.json> <object-file> <out>
           ndes-swift-tool encrypt-object <vault.json> <in> <out-object> --name N --dir D
           ndes-swift-tool seal-inbox     <vault.json> <in> <out-inbox>  --name N --dir D [--device-id HEX]
           ndes-swift-tool ingest-inbox   <vault.json> <inbox-file> <out-object>
           ndes-swift-tool init           <vault-dir> [--device-label L]
           ndes-swift-tool unlock         <vault.json>
           ndes-swift-tool show-meta      <vault.json> <object-file>
    """

func wipe(_ b: inout [UInt8]) {
    b.withUnsafeMutableBytes { p in if let a = p.baseAddress { _ = memset_s(a, p.count, 0, p.count) } }
}

func readPassphrase() -> [UInt8] {
    var b = [UInt8](FileHandle.standardInput.readDataToEndOfFile())
    if b.last == 0x0A { b.removeLast() }
    return b
}

func unlock(_ vaultJSONPath: String) -> Vault {
    guard let json = FileManager.default.contents(atPath: vaultJSONPath) else { fail("cannot read \(vaultJSONPath)") }
    var pw = readPassphrase()
    defer { wipe(&pw) }
    do {
        return try Vault.unlock(vaultJSON: json, passphraseUTF8: pw)
    } catch {
        fail("\(error)")
    }
}

/// Opens the vault from a passphrase, or (test builds, --vk-stdin) from raw VK.
func openVault(_ vaultJSONPath: String, vkStdin: Bool) -> Vault {
    #if NDES_TESTVECTORS
    if vkStdin {
        guard let json = FileManager.default.contents(atPath: vaultJSONPath) else { fail("cannot read \(vaultJSONPath)") }
        do { _ = try VaultConfig.parse(json) } catch { fail("\(error)") }
        var hexChars = readPassphrase()
        defer { wipe(&hexChars) }
        guard hexChars.count == 64 else { fail("--vk-stdin needs 64 hex characters") }
        var vk = [UInt8]()
        defer { wipe(&vk) }
        var i = 0
        while i < 64 {
            guard let b = UInt8(String(decoding: hexChars[i..<(i + 2)], as: UTF8.self), radix: 16) else { fail("bad VK hex") }
            vk.append(b)
            i += 2
        }
        do {
            return try Vault(vk: vk)
        } catch {
            fail("\(error)")
        }
    }
    #else
    if vkStdin { fail("--vk-stdin is not available in this build", 2) }
    #endif
    return unlock(vaultJSONPath)
}

func openRead(_ path: String) -> FileHandle {
    guard let h = FileHandle(forReadingAtPath: path) else { fail("cannot open \(path)") }
    return h
}

func create(_ path: String) -> FileHandle {
    guard FileManager.default.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600]),
          let h = FileHandle(forWritingAtPath: path) else { fail("cannot create \(path)") }
    return h
}

func hex(_ b: [UInt8]) -> String {
    b.map { String(format: "%02x", $0) }.joined()
}

/// The vault's state, from the record files in state/ next to vault.json.
func loadState(_ vault: Vault, vaultJSON: String) -> VaultState {
    let dir = URL(fileURLWithPath: vaultJSON).deletingLastPathComponent().appendingPathComponent("state")
    let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
    let records = names.filter { $0.hasSuffix(".rec") }.sorted().map { name in
        RecoveryCandidate(path: "state/\(name)") { FileInput(openRead(dir.appendingPathComponent(name).path)) }
    }
    return vault.loadState(records).state
}

/// Builds metadata from --name/--dir and the input file's mtime (ns).
/// Returns --device-id too, if given.
func metadata(_ args: [String], input: String) -> (Metadata, String?) {
    var name: String?
    var dir = ""
    var device: String?
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--name" where i + 1 < args.count: name = args[i + 1]; i += 2
        case "--dir" where i + 1 < args.count: dir = args[i + 1]; i += 2
        case "--device-id" where i + 1 < args.count: device = args[i + 1]; i += 2
        default: fail("unknown argument \(args[i])\n\(usage)", 2)
        }
    }
    guard let name else { fail("--name is required", 2) }
    var st = stat()
    guard stat(input, &st) == 0 else { fail("cannot stat \(input)") }
    let (ns, o1) = Int64(st.st_mtimespec.tv_sec).multipliedReportingOverflow(by: 1_000_000_000)
    let (mtime, o2) = ns.addingReportingOverflow(Int64(st.st_mtimespec.tv_nsec))
    guard !o1, !o2 else { fail("mtime out of range") }
    do {
        // Metadata(name:dir:...) normalizes name and dir to NFC (SPEC 5.2).
        return (try Metadata(name: name, dir: dir, mtime: mtime, mime: "", rev: 1, size: Int64(st.st_size)), device)
    } catch {
        fail("\(error)")
    }
}

func args(_ argv: [String], _ n: Int) -> [String] {
    guard argv.count >= n + 1 else { fail(usage, 2) }
    return Array(argv[1...n])
}

/// Strips `dirname(<vault.json>)/` from `path` if `path` starts with it,
/// leaving the vault-relative path (`objects/<xx>/<id>.obj` or `inbox/<id>.inb`).
func vaultRelative(_ path: String, vaultJSON: String) -> String {
    if let slash = vaultJSON.lastIndex(of: "/") {
        let prefix = String(vaultJSON[...slash])
        if path.hasPrefix(prefix) {
            return String(path.dropFirst(prefix.count))
        }
    }
    return path
}

let argv = Array(CommandLine.arguments.dropFirst())
guard let cmd = argv.first else { fail(usage, 2) }

switch cmd {
case "decrypt-object":
    let a = args(argv, 3)
    let vkStdin = argv.count == 5 && argv[4] == "--vk-stdin"
    guard argv.count == 4 || vkStdin else { fail(usage, 2) }
    let vault = openVault(a[0], vkStdin: vkStdin)
    let out = create(a[2])
    do {
        let expected = try FileID(objectPath: vaultRelative(a[1], vaultJSON: a[0]))
        try vault.decryptObject(FileInput(openRead(a[1])), expected: expected, to: FileOutput(out))
        try out.close()
    } catch {
        try? FileManager.default.removeItem(atPath: a[2])
        fail("\(error)")
    }

case "ingest-inbox":
    let a = args(argv, 3)
    guard argv.count == 4 else { fail(usage, 2) }
    let vault = unlock(a[0])
    let state = loadState(vault, vaultJSON: a[0])
    let out = create(a[2])
    do {
        let expected = try FileID(inboxPath: URL(fileURLWithPath: a[1]).lastPathComponent)
        let r = try vault.ingest(inbox: FileInput(openRead(a[1])), expected: expected, state: state, to: FileOutput(out))
        try out.close()
        print(r.objectID.hex)
    } catch {
        try? FileManager.default.removeItem(atPath: a[2])
        fail("\(error)")
    }

case "encrypt-object", "seal-inbox":
    let a = args(argv, 3)
    var extra = Array(argv.dropFirst(4))
    let vkStdin = extra.contains("--vk-stdin")
    extra.removeAll { $0 == "--vk-stdin" }
    let (meta, deviceHex) = metadata(extra, input: a[1])
    let vault = openVault(a[0], vkStdin: vkStdin)
    var sealer: InboxSealer?
    if cmd == "seal-inbox" {
        do {
            let device = try deviceHex.map { try DeviceID(hex: $0) }
                ?? loadState(vault, vaultJSON: a[0]).allDevices.first(where: { !$0.revoked })?.id
            guard let device else { fail("the vault has no unrevoked device; pass --device-id") }
            sealer = vault.makeInboxSealer(deviceID: device)
        } catch {
            fail("\(error)")
        }
    } else if deviceHex != nil {
        fail("--device-id is for seal-inbox", 2)
    }
    let out = create(a[2])
    do {
        let input = FileInput(openRead(a[1]))
        let id = try sealer.map { try $0.seal(plaintext: input, metadata: meta, to: FileOutput(out)) }
            ?? vault.writeObject(plaintext: input, metadata: meta, to: FileOutput(out))
        try out.close()
        print(id.hex)
    } catch {
        try? FileManager.default.removeItem(atPath: a[2])
        fail("\(error)")
    }

case "init":
    let a = args(argv, 1)
    var label = "mac"
    if argv.count == 4, argv[2] == "--device-label" {
        label = argv[3]
    } else if argv.count != 2 {
        fail(usage, 2)
    }
    let dir = URL(fileURLWithPath: a[0])
    guard !FileManager.default.fileExists(atPath: dir.path) else { fail("\(a[0]) already exists") }
    var pw = readPassphrase()
    defer { wipe(&pw) }
    guard let pass = String(bytes: pw, encoding: .utf8) else { fail("passphrase is not valid UTF-8") }
    do {
        let created = try Vault.create(passphrase: pass)
        let fm = FileManager.default
        let attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: attrs)
        try fm.createDirectory(at: dir.appendingPathComponent("objects"), withIntermediateDirectories: false, attributes: attrs)
        try fm.createDirectory(at: dir.appendingPathComponent("state"), withIntermediateDirectories: false, attributes: attrs)
        let created_ns = Int64(Date().timeIntervalSince1970 * 1e9)
        let rec = try created.vault.sealRecord(.device(id: DeviceID.random(), label: label, created: created_ns))
        guard fm.createFile(atPath: dir.appendingPathComponent(rec.id.recordPath).path, contents: rec.file,
                            attributes: [.posixPermissions: 0o600]) else { fail("cannot write the device record") }
        let json = dir.appendingPathComponent("vault.json").path
        guard fm.createFile(atPath: json, contents: created.vaultJSON, attributes: [.posixPermissions: 0o600]) else {
            fail("cannot write vault.json")
        }
        // Read back and unlock, as SPEC 4.3 init step 3 requires.
        guard let back = fm.contents(atPath: json) else { fail("cannot read back vault.json") }
        _ = try Vault.unlock(vaultJSON: back, passphrase: pass)
    } catch {
        fail("\(error)")
    }

case "unlock":
    let a = args(argv, 1)
    guard argv.count == 2 else { fail(usage, 2) }
    _ = unlock(a[0])
    print("unlocked")

case "show-meta":
    let a = args(argv, 2)
    guard argv.count == 3 else { fail(usage, 2) }
    let vault = unlock(a[0])
    do {
        let r = try vault.openObject(FileInput(openRead(a[1])),
                                     expected: FileID(objectPath: vaultRelative(a[1], vaultJSON: a[0])))
        try r.decryptAll(to: DiscardOutput())
        print("name_hex: \(hex(r.metadata.nameUTF8))")
        print("dir_hex: \(hex(r.metadata.dirUTF8))")
        print("nfc: \(r.metadata.isNFC)")
    } catch {
        fail("\(error)")
    }

#if NDES_TESTVECTORS
case "show-keys":
    let a = args(argv, 1)
    guard argv.count == 2 else { fail(usage, 2) }
    print(TestExports.keyReport(unlock(a[0])), terminator: "")
#endif

default:
    fail(usage, 2)
}

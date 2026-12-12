import Foundation
import NdesCore
import CryptoKit

// Arguments: the test-vector VK as hex, and the testvectors/ directory
// (its state records make the vault state the inbox commands use).
guard CommandLine.arguments.count == 3 else {
    FileHandle.standardError.write(Data("usage: SwiftHarness <vk hex> <testvectors dir>\n".utf8))
    exit(2)
}
let vkHex = CommandLine.arguments[1]
let vectorsDir = URL(fileURLWithPath: CommandLine.arguments[2])
func hexDecode(_ s: String) -> [UInt8] {
    var out = [UInt8]()
    let chars = Array(s.utf8)
    var i = 0
    while i < chars.count {
        func val(_ c: UInt8) -> UInt8 {
            if c >= 48 && c <= 57 { return c - 48 }
            if c >= 97 && c <= 102 { return c - 97 + 10 }
            if c >= 65 && c <= 70 { return c - 65 + 10 }
            return 0
        }
        out.append((val(chars[i]) << 4) | val(chars[i+1]))
        i += 2
    }
    return out
}

let testVK = hexDecode(vkHex)
let vault = try! Vault(vk: testVK)

let state: VaultState = {
    let vectors = try! JSONSerialization.jsonObject(with: Data(contentsOf: vectorsDir.appendingPathComponent("vectors.json"))) as! [String: Any]
    let records = (vectors["state"] as! [[String: Any]]).map { r in
        let data = try! Data(contentsOf: vectorsDir.appendingPathComponent(r["file"] as! String))
        return RecoveryCandidate(path: r["path"] as! String) { DataInput(data) }
    }
    let (st, skipped) = vault.loadState(records)
    precondition(skipped.isEmpty, "a state vector did not open")
    return st
}()

let stdin = FileHandle.standardInput
let stdout = FileHandle.standardOutput

func readExact(_ n: Int) -> Data? {
    var d = Data()
    while d.count < n {
        guard let chunk = try? stdin.read(upToCount: n - d.count), !chunk.isEmpty else {
            return nil
        }
        d.append(chunk)
    }
    return d
}

func sendReply(status: UInt8, payload: Data) {
    var header = Data([status])
    var len = UInt32(payload.count).bigEndian
    withUnsafeBytes(of: &len) { header.append(contentsOf: $0) }
    try! stdout.write(contentsOf: header)
    if !payload.isEmpty {
        try! stdout.write(contentsOf: payload)
    }
}

func sendSuccess(_ payload: Data) {
    sendReply(status: 0, payload: payload)
}

func sendError(_ err: Error) {
    let errClass: String
    if let ve = err as? NdesError {
        errClass = ve.vectorClass
    } else {
        errClass = "malformed"
    }
    sendReply(status: 1, payload: Data(errClass.utf8))
}

func sha256(_ data: Data) -> Data {
    Data(SHA256.hash(data: data))
}

func fileIDFromBytes(_ raw: [UInt8]) throws -> FileID {
    guard raw.count == 16 else { throw NdesError.path("file_id must be 16 bytes") }
    let h = raw.map { String(format: "%02x", $0) }.joined()
    return try FileID(objectPath: "objects/\(h.prefix(2))/\(h).obj")
}

func metaSummary(_ m: Metadata) -> Data {
    let s = "\(m.name)|\(m.dir)|\(m.mtime)|\(m.mime)|\(m.rev)|\(m.size)"
    return sha256(Data(s.utf8))
}

while true {
    guard let cmdData = readExact(1) else { break }
    let cmd = cmdData[0]
    guard let lenData = readExact(4) else { break }
    let len = Int(lenData.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian })
    guard let payload = readExact(len) else { break }

    autoreleasepool {
        switch cmd {
        case 1: // ParseConfig
            do {
                let cfg = try VaultConfig.parse(payload)
                sendSuccess(sha256(cfg.serialized()))
            } catch {
                sendError(error)
            }

        case 2: // DecodeMetadata
            do {
                let meta = try Metadata.parse(padded: payload)
                sendSuccess(metaSummary(meta))
            } catch {
                sendError(error)
            }

        case 3: // DecryptObject
            guard payload.count >= 16 else {
                sendError(NdesError.malformed("payload too short"))
                return
            }
            do {
                let expectedID = try fileIDFromBytes([UInt8](payload[0..<16]))
                let objData = payload[16...]
                let input = DataInput(objData)
                let out = DataOutput()
                let meta = try vault.decryptObject(input, expected: expectedID, to: out)
                var res = sha256(out.data)
                res.append(metaSummary(meta))
                sendSuccess(res)
            } catch {
                sendError(error)
            }

        case 4: // IngestInbox, then decrypt the object it made
            guard payload.count >= 16 else {
                sendError(NdesError.malformed("payload too short"))
                return
            }
            do {
                let expectedID = try fileIDFromBytes([UInt8](payload[0..<16]))
                let out = DataOutput()
                let r = try vault.ingest(inbox: DataInput(payload[16...]), expected: expectedID, state: state, to: out)
                let objOut = DataOutput()
                let meta = try vault.decryptObject(DataInput(out.data), expected: r.objectID, to: objOut)
                guard meta == r.metadata else {
                    sendError(NdesError.metadata("ingested metadata mismatch"))
                    return
                }
                var res = sha256(objOut.data)
                res.append(metaSummary(meta))
                sendSuccess(res)
            } catch {
                sendError(error)
            }

        case 6: // DecodeRecoveryKey
            guard let str = String(data: payload, encoding: .utf8) else {
                sendError(NdesError.malformed("invalid utf8"))
                return
            }
            do {
                let v = try Vault(recoveryKey: str)
                sendSuccess(Data(v.exportVK()))
            } catch {
                sendError(error)
            }

        case 7: // ParseObjectPath
            guard let str = String(data: payload, encoding: .utf8) else {
                sendError(NdesError.path("invalid utf8"))
                return
            }
            do {
                let fid = try FileID(objectPath: str)
                let raw = hexDecode(fid.hex)
                sendSuccess(Data(raw))
            } catch {
                sendError(error)
            }

        case 8: // ParseInboxName (a bare <id>.inb)
            guard let str = String(data: payload, encoding: .utf8) else {
                sendError(NdesError.path("invalid utf8"))
                return
            }
            do {
                let fid = try FileID(inboxPath: str)
                let raw = hexDecode(fid.hex)
                sendSuccess(Data(raw))
            } catch {
                sendError(error)
            }

        case 9: // CompareIngested
            guard payload.count >= 20 else {
                sendError(NdesError.malformed("payload too short"))
                return
            }
            do {
                let expectedID = try fileIDFromBytes([UInt8](payload[0..<16]))
                let inbLen = Int(payload[16..<20].withUnsafeBytes { $0.load(as: UInt32.self).bigEndian })
                guard payload.count >= 20 + inbLen else {
                    sendError(NdesError.malformed("inbox length mismatch"))
                    return
                }
                let inbData = payload[20..<(20 + inbLen)]
                let objData = payload[(20 + inbLen)...]
                let result = try vault.compareIngested(
                    inbox: DataInput(inbData),
                    existingObject: DataInput(objData),
                    expected: expectedID,
                    state: state
                )
                let code: UInt8 = (result == .alreadyIngested) ? 1 : 0
                sendSuccess(Data([code]))
            } catch {
                sendError(error)
            }

        case 10: // OpenRecord: expected record id (16) | record file
            guard payload.count >= 16 else {
                sendError(NdesError.malformed("payload too short"))
                return
            }
            do {
                let h = [UInt8](payload[0..<16]).map { String(format: "%02x", $0) }.joined()
                let id = try FileID(recordPath: "state/\(h).rec")
                let summary: String
                switch try vault.openRecord(payload[16...], expected: id) {
                case .device(let d, let label, let created): summary = "device|\(d.hex)|\(label)|\(created)"
                case .revoke(let d): summary = "revoke|\(d.hex)"
                case .tombstone(let o): summary = "tombstone|\(o.hex)"
                }
                sendSuccess(sha256(Data(summary.utf8)))
            } catch {
                sendError(error)
            }

        default:
            sendError(NdesError.malformed("unknown cmd \(cmd)"))
        }
    }
}

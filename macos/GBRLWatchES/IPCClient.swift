import Foundation
import Darwin

/// Streams newline-delimited JSON events over the authenticated Unix domain
/// socket to the Go `gbrl-watch` supervisor.
final class IPCClient {
    private let socketPath: String
    private var fd: Int32 = -1
    private let ioLock = NSLock()

    init(socketPath: String) {
        self.socketPath = socketPath
    }

    deinit {
        if fd >= 0 {
            close(fd)
        }
    }

    func connect() {
        ioLock.lock()
        defer { ioLock.unlock() }

        let sock = socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else { return }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        _ = socketPath.withCString { cstr in
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                    strncpy(dst, cstr, maxLen - 1)
                }
            }
        }

        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(sock, sa, len)
            }
        }
        if res == 0 {
            self.fd = sock
        } else {
            close(sock)
        }
    }

    func sendJSON(_ obj: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []) else {
            return
        }
        var line = data
        line.append(0x0A) // '\n'

        ioLock.lock()
        defer { ioLock.unlock() }
        if fd < 0 { return }
        _ = line.withUnsafeBytes { raw in
            Darwin.write(fd, raw.baseAddress, line.count)
        }
    }

    func sendAuthAndWait(payload: [String: Any], authID: UInt64) -> Bool {
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: []) else {
            return false
        }
        var line = data
        line.append(0x0A)

        ioLock.lock()
        defer { ioLock.unlock() }
        if fd < 0 { return false }

        _ = line.withUnsafeBytes { raw in
            Darwin.write(fd, raw.baseAddress, line.count)
        }

        // Read newline-delimited AuthResponse: {"auth_id": ..., "allow": true/false}
        var buf = [UInt8](repeating: 0, count: 512)
        let n = Darwin.read(fd, &buf, buf.count)
        guard n > 0 else { return false }

        let respData = Data(buf[0..<n])
        if let json = try? JSONSerialization.jsonObject(with: respData) as? [String: Any],
           let respID = json["auth_id"] as? UInt64,
           respID == authID,
           let allow = json["allow"] as? Bool {
            return allow
        }
        return false
    }
}

import Foundation
import EndpointSecurity
import Darwin

/// Wraps `es_new_client` and streams process/file events to `gbrl-watch` over IPC.
final class ESClient {
    private let ipc: IPCClient
    private let enforceAuth: Bool
    private var client: OpaquePointer?
    private let authLock = NSLock()
    private var nextAuthID: UInt64 = 1

    init(ipc: IPCClient, enforceAuth: Bool) {
        self.ipc = ipc
        self.enforceAuth = enforceAuth
    }

    deinit {
        if let c = client {
            es_delete_client(c)
        }
    }

    func start() -> Bool {
        var newClient: OpaquePointer?
        let result = es_new_client(&newClient) { [weak self] client, message in
            self?.handleMessage(client: client, message: message.pointee)
        }

        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let esClient = newClient else {
            fputs("GBRLWatchES: es_new_client failed with \(result.rawValue)\n", stderr)
            return false
        }
        self.client = esClient

        var events: [es_event_type_t] = [
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_EXIT,
            ES_EVENT_TYPE_NOTIFY_OPEN,
            ES_EVENT_TYPE_NOTIFY_CREATE,
            ES_EVENT_TYPE_NOTIFY_RENAME,
            ES_EVENT_TYPE_NOTIFY_UNLINK,
        ]
        if enforceAuth {
            events.append(ES_EVENT_TYPE_AUTH_OPEN)
            events.append(ES_EVENT_TYPE_AUTH_EXEC)
        }

        let subRes = es_subscribe(esClient, events, UInt32(events.count))
        guard subRes == ES_RETURN_SUCCESS else {
            fputs("GBRLWatchES: es_subscribe failed\n", stderr)
            return false
        }
        return true
    }

    private func handleMessage(client: OpaquePointer, message: es_message_t) {
        let proc = message.process.pointee
        let pid = audit_token_to_pid(proc.audit_token)
        let pidVer = audit_token_to_pidversion(proc.audit_token)
        let ppid = proc.ppid
        let parentVer = audit_token_to_pidversion(proc.parent_audit_token)
        let uid = audit_token_to_euid(proc.audit_token)
        let exe = stringFromESToken(proc.executable.pointee.path)

        var payload: [String: Any] = [
            "pid": pid,
            "pid_version": pidVer,
            "ppid": ppid,
            "parent_pid_version": parentVer,
            "uid": uid,
            "exe": exe,
            "timestamp": ISO8601DateFormatter().string(from: Date()),
        ]

        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_FORK:
            payload["event_type"] = "NOTIFY_FORK"
            let child = message.event.fork.child.pointee
            payload["pid"] = audit_token_to_pid(child.audit_token)
            payload["pid_version"] = audit_token_to_pidversion(child.audit_token)
            payload["ppid"] = pid
            payload["parent_pid_version"] = pidVer

        case ES_EVENT_TYPE_NOTIFY_EXEC:
            payload["event_type"] = "NOTIFY_EXEC"
            let target = message.event.exec.target.pointee
            payload["path"] = stringFromESToken(target.executable.pointee.path)

        case ES_EVENT_TYPE_AUTH_EXEC:
            payload["event_type"] = "AUTH_EXEC"
            let target = message.event.exec.target.pointee
            payload["path"] = stringFromESToken(target.executable.pointee.path)
            handleAuthEvent(client: client, message: message, payload: &payload, isFlagsAuth: false)
            return

        case ES_EVENT_TYPE_NOTIFY_EXIT:
            payload["event_type"] = "NOTIFY_EXIT"

        case ES_EVENT_TYPE_NOTIFY_OPEN:
            payload["event_type"] = "NOTIFY_OPEN"
            payload["path"] = stringFromESToken(message.event.open.file.pointee.path)
            payload["flags"] = message.event.open.fflag

        case ES_EVENT_TYPE_AUTH_OPEN:
            payload["event_type"] = "AUTH_OPEN"
            payload["path"] = stringFromESToken(message.event.open.file.pointee.path)
            payload["flags"] = message.event.open.fflag
            handleAuthEvent(client: client, message: message, payload: &payload, isFlagsAuth: true)
            return

        case ES_EVENT_TYPE_NOTIFY_CREATE:
            payload["event_type"] = "NOTIFY_CREATE"
            if message.event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                payload["path"] = stringFromESToken(message.event.create.destination.existing_file.pointee.path)
            } else {
                let dir = stringFromESToken(message.event.create.destination.new_path.dir.pointee.path)
                let name = stringFromESToken(message.event.create.destination.new_path.filename)
                payload["path"] = (dir as NSString).appendingPathComponent(name)
            }

        case ES_EVENT_TYPE_NOTIFY_RENAME:
            payload["event_type"] = "NOTIFY_RENAME"
            payload["path"] = stringFromESToken(message.event.rename.source.pointee.path)
            if message.event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                payload["dest_path"] = stringFromESToken(message.event.rename.destination.existing_file.pointee.path)
            } else {
                let dir = stringFromESToken(message.event.rename.destination.new_path.dir.pointee.path)
                let name = stringFromESToken(message.event.rename.destination.new_path.filename)
                payload["dest_path"] = (dir as NSString).appendingPathComponent(name)
            }

        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            payload["event_type"] = "NOTIFY_UNLINK"
            payload["path"] = stringFromESToken(message.event.unlink.target.pointee.path)

        default:
            return
        }

        ipc.sendJSON(payload)
    }

    private func handleAuthEvent(
        client: OpaquePointer,
        message: es_message_t,
        payload: inout [String: Any],
        isFlagsAuth: Bool
    ) {
        authLock.lock()
        let authID = nextAuthID
        nextAuthID += 1
        authLock.unlock()

        payload["auth_id"] = authID
        let allow = ipc.sendAuthAndWait(payload: payload, authID: authID)

        var msgCopy = message
        if isFlagsAuth {
            let flags: UInt32 = allow ? 0xFFFF_FFFF : 0
            es_respond_flags_result(client, &msgCopy, flags, false)
        } else {
            let res: es_auth_result_t = allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY
            es_respond_auth_result(client, &msgCopy, res, false)
        }
    }

    private func stringFromESToken(_ tok: es_string_token_t) -> String {
        guard let data = tok.data, tok.length > 0 else { return "" }
        let buf = UnsafeBufferPointer(start: data, count: tok.length)
        return String(decoding: Data(buffer: buf), as: UTF8.self)
    }
}

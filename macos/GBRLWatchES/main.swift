import Foundation
import EndpointSecurity

/// Entry point for the GBRLWatchES Endpoint Security System Extension.
@main
struct GBRLWatchESMain {
    static func main() {
        let socketPath = ProcessInfo.processInfo.environment["GBRL_ES_SOCKET"]
            ?? (NSTemporaryDirectory() as NSString).appendingPathComponent("gbrl-es.sock")
        let enforceAuth = ProcessInfo.processInfo.environment["GBRL_ES_ENFORCE"] == "1"

        let ipc = IPCClient(socketPath: socketPath)
        ipc.connect()

        let client = ESClient(ipc: ipc, enforceAuth: enforceAuth)
        guard client.start() else {
            fputs("GBRLWatchES: failed to initialize es_new_client\n", stderr)
            exit(1)
        }

        dispatchMain()
    }
}

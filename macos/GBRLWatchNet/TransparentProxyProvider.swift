import Foundation
import NetworkExtension
import Network

/// Intercepts outbound TCP/UDP flows from the sandboxed macOS agent user
/// (`_gbrl_sandbox`), blocks QUIC (UDP/443), and forwards TCP flows to
/// `gbrl-watch`'s local egress proxy so HTTPS logging and Level 2 decoy
/// scanning work seamlessly.
final class TransparentProxyProvider: NETransparentProxyProvider {
    private let proxyHost = "127.0.0.1"
    private let proxyPort: UInt16 = 8443
    private let queue = DispatchQueue(label: "dev.gbrl.watch.net.proxy", attributes: .concurrent)

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        // Intercept all IPv4/IPv6 TCP and UDP outbound traffic except loopback.
        let tcpRule = NENetworkRule(
            remoteNetwork: nil,
            remotePrefix: 0,
            localNetwork: nil,
            localPrefix: 0,
            protocol: .TCP,
            direction: .outbound
        )
        let udpRule = NENetworkRule(
            remoteNetwork: nil,
            remotePrefix: 0,
            localNetwork: nil,
            localPrefix: 0,
            protocol: .UDP,
            direction: .outbound
        )
        settings.includedNetworkRules = [tcpRule, udpRule]

        setTunnelNetworkSettings(settings) { error in
            completionHandler(error)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udpFlow = flow as? NEAppProxyUDPFlow {
            return handleUDPFlow(udpFlow)
        }
        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            return handleTCPFlow(tcpFlow)
        }
        return false
    }

    private func handleUDPFlow(_ flow: NEAppProxyUDPFlow) -> Bool {
        // Block QUIC (UDP/443) so clients fall back to TCP/HTTPS through the proxy.
        flow.open(withLocalEndpoint: nil) { error in
            if error != nil {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            flow.readDatagrams { datagrams, endpoints, readErr in
                if let readErr = readErr {
                    flow.closeReadWithError(readErr)
                    flow.closeWriteWithError(readErr)
                    return
                }
                guard let endpoints = endpoints else { return }
                for ep in endpoints {
                    if let hostEp = ep as? NWHostEndpoint, hostEp.port == "443" {
                        let blocked = NSError(
                            domain: "dev.gbrl.watch.net",
                            code: Int(EACCES),
                            userInfo: [NSLocalizedDescriptionKey: "QUIC (UDP/443) blocked by gbrl-watch"]
                        )
                        flow.closeReadWithError(blocked)
                        flow.closeWriteWithError(blocked)
                        return
                    }
                }
                // Non-QUIC UDP (e.g., DNS) is not forwarded directly; fail closed.
                _ = datagrams
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
            }
        }
        return true
    }

    private func handleTCPFlow(_ flow: NEAppProxyTCPFlow) -> Bool {
        guard let remote = flow.remoteEndpoint as? NWHostEndpoint else {
            return false
        }
        // Avoid proxying connections already destined for our local egress proxy.
        if remote.hostname == proxyHost && remote.port == "\(proxyPort)" {
            return false
        }

        let targetPort = NWEndpoint.Port(rawValue: proxyPort)!
        let conn = NWConnection(host: NWEndpoint.Host(proxyHost), port: targetPort, using: .tcp)

        flow.open(withLocalEndpoint: nil) { [weak self] error in
            guard let self = self, error == nil else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    self.pumpFlowToConn(flow: flow, conn: conn)
                    self.pumpConnToFlow(conn: conn, flow: flow)
                case .failed(let err):
                    flow.closeReadWithError(err)
                    flow.closeWriteWithError(err)
                case .cancelled:
                    flow.closeReadWithError(nil)
                    flow.closeWriteWithError(nil)
                default:
                    break
                }
            }
            conn.start(queue: self.queue)
        }
        return true
    }

    private func pumpFlowToConn(flow: NEAppProxyTCPFlow, conn: NWConnection) {
        flow.readData { [weak self] data, err in
            if let err = err {
                conn.cancel()
                flow.closeReadWithError(err)
                return
            }
            guard let data = data, !data.isEmpty else {
                conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                return
            }
            conn.send(content: data, completion: .contentProcessed { sendErr in
                if let sendErr = sendErr {
                    flow.closeReadWithError(sendErr)
                    return
                }
                self?.pumpFlowToConn(flow: flow, conn: conn)
            })
        }
    }

    private func pumpConnToFlow(conn: NWConnection, flow: NEAppProxyTCPFlow) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            if let err = err {
                flow.closeWriteWithError(err)
                return
            }
            if let data = data, !data.isEmpty {
                flow.write(data) { writeErr in
                    if let writeErr = writeErr {
                        conn.cancel()
                        flow.closeWriteWithError(writeErr)
                        return
                    }
                    if isComplete {
                        flow.closeWriteWithError(nil)
                    } else {
                        self?.pumpConnToFlow(conn: conn, flow: flow)
                    }
                }
            } else if isComplete {
                flow.closeWriteWithError(nil)
            }
        }
    }
}

package egress

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	// DefaultForwarderAddr is the sandbox loopback proxy endpoint.
	DefaultForwarderAddr = "127.0.0.1:3128"
	// DefaultSandboxProxySock is the in-sandbox Unix socket path mounted from $S/proxy.sock.
	DefaultSandboxProxySock = "/run/gbrl/proxy.sock"
)

// Forwarder bridges TCP connections on a sandbox loopback port (127.0.0.1:3128)
// to the host egress proxy Unix domain socket (/run/gbrl/proxy.sock).
type Forwarder struct {
	listenAddr string
	socketPath string
	listener   net.Listener
	wg         sync.WaitGroup
	closed     atomic.Bool
}

// StartForwarder starts a TCP-to-Unix-socket forwarder.
func StartForwarder(listenAddr, socketPath string) (*Forwarder, error) {
	if listenAddr == "" {
		listenAddr = DefaultForwarderAddr
	}
	if socketPath == "" {
		socketPath = DefaultSandboxProxySock
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("egress forwarder: listen %q: %w", listenAddr, err)
	}
	f := &Forwarder{
		listenAddr: ln.Addr().String(),
		socketPath: socketPath,
		listener:   ln,
	}
	f.wg.Add(1)
	go f.acceptLoop()
	return f, nil
}

// Addr returns the bound TCP address (useful when listening on 127.0.0.1:0 in tests).
func (f *Forwarder) Addr() string {
	if f == nil || f.listener == nil {
		return ""
	}
	return f.listener.Addr().String()
}

// Close stops accepting new connections and waits for active bridges to finish.
func (f *Forwarder) Close() error {
	if f == nil {
		return nil
	}
	f.closed.Store(true)
	err := f.listener.Close()
	f.wg.Wait()
	return err
}

func (f *Forwarder) acceptLoop() {
	defer f.wg.Done()
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			if f.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		f.wg.Add(1)
		go func(c net.Conn) {
			defer f.wg.Done()
			defer c.Close()
			f.bridge(c)
		}(conn)
	}
}

func (f *Forwarder) bridge(tcpConn net.Conn) {
	unixConn, err := net.Dial("unix", f.socketPath)
	if err != nil {
		return
	}
	defer unixConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(unixConn, tcpConn)
		if uc, ok := unixConn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tcpConn, unixConn)
		if tc, ok := tcpConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// ProxyEnv returns the standard proxy environment variables pointing to listenAddr.
func ProxyEnv(listenAddr string) map[string]string {
	if listenAddr == "" {
		listenAddr = DefaultForwarderAddr
	}
	proxyURL := "http://" + listenAddr
	return map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"ALL_PROXY":   proxyURL,
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
		"all_proxy":   proxyURL,
		"NO_PROXY":    "localhost,127.0.0.1",
		"no_proxy":    "localhost,127.0.0.1",
	}
}

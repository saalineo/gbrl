// Package egress implements the host-side HTTP/HTTPS egress proxy,
// sandbox loopback forwarder, local Level 2 CA, and streaming payload scanner.
package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

// FlowEvent summarizes a single proxied or blocked egress connection/request.
type FlowEvent struct {
	SessionID   string        `json:"session_id"`
	Host        string        `json:"host"`
	ResolvedIP  string        `json:"resolved_ip,omitempty"`
	Port        int           `json:"port"`
	Proto       string        `json:"proto"`
	BytesOut    int64         `json:"bytes_out"`
	BytesIn     int64         `json:"bytes_in"`
	Duration    time.Duration `json:"duration"`
	Blocked     bool          `json:"blocked,omitempty"`
	Uninspected bool          `json:"uninspected,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	Matches     []ScanMatch   `json:"matches,omitempty"`
	Timestamp   time.Time     `json:"timestamp"`
}

// ProxyConfig configures the host-side egress proxy.
type ProxyConfig struct {
	SocketPath       string
	SessionID        string
	AllowPrivateIPs  bool
	AllowedHosts     []string
	TLSCA            *CA
	Scanner          *StreamScanner
	OnEvent          func(interceptor.CallRecord)
	OnFlow           func(FlowEvent)
	OnTLSUninspected func(host, reason string)
	Resolver         func(ctx context.Context, network, host string) ([]net.IP, error)
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Proxy is a host-side HTTP/HTTPS CONNECT proxy listening on a Unix socket.
type Proxy struct {
	cfg      ProxyConfig
	listener net.Listener
	wg       sync.WaitGroup
	closed   atomic.Bool
	allowed  map[string]bool
}

// NewProxy creates and starts a Proxy listening on cfg.SocketPath.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	if cfg.SocketPath == "" {
		return nil, errors.New("egress: socket path is required")
	}
	_ = os.Remove(cfg.SocketPath)

	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("egress: listen %q: %w", cfg.SocketPath, err)
	}
	_ = os.Chmod(cfg.SocketPath, 0o600)

	allowed := make(map[string]bool, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = true
	}

	p := &Proxy{
		cfg:      cfg,
		listener: ln,
		allowed:  allowed,
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Close stops accepting new connections and waits for active handlers to finish.
func (p *Proxy) Close() error {
	if p == nil {
		return nil
	}
	p.closed.Store(true)
	err := p.listener.Close()
	p.wg.Wait()
	_ = os.Remove(p.cfg.SocketPath)
	return err
}

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer c.Close()
			p.handleConn(c)
		}(conn)
	}
}

func (p *Proxy) handleConn(clientConn net.Conn) {
	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	if req.Method == http.MethodConnect {
		p.handleConnect(clientConn, br, req)
		return
	}
	p.handleHTTP(clientConn, req)
}

func (p *Proxy) handleConnect(clientConn net.Conn, br *bufio.Reader, req *http.Request) {
	start := time.Now()
	host, port := splitHostPortDefault(req.Host, 443)
	if host == "" {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	targetIP, err := p.resolveAndCheck(ctx, host)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\n\r\n")
		p.emitBlocked(host, port, "https", err.Error(), start)
		return
	}

	dialAddr := net.JoinHostPort(targetIP.String(), strconv.Itoa(port))
	upstreamConn, err := p.dial(ctx, "tcp", dialAddr)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		p.emitFlowAndRecord(FlowEvent{
			SessionID:  p.cfg.SessionID,
			Host:       host,
			ResolvedIP: targetIP.String(),
			Port:       port,
			Proto:      "https",
			Duration:   time.Since(start),
			Blocked:    true,
			Reason:     err.Error(),
			Timestamp:  start,
		})
		return
	}
	defer upstreamConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Level 2 TLS inspection when CA is configured.
	if p.cfg.TLSCA != nil {
		p.handleConnectMITM(clientConn, br, upstreamConn, host, targetIP.String(), port, start)
		return
	}

	// Level 1 metadata-only CONNECT tunnel.
	var bytesOut, bytesIn atomic.Int64
	var copyWG sync.WaitGroup
	copyWG.Add(2)

	go func() {
		defer copyWG.Done()
		n, _ := io.Copy(upstreamConn, br)
		bytesOut.Add(n)
		if tc, ok := upstreamConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer copyWG.Done()
		n, _ := io.Copy(clientConn, upstreamConn)
		bytesIn.Add(n)
		if uc, ok := clientConn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()
	copyWG.Wait()

	p.emitFlowAndRecord(FlowEvent{
		SessionID:  p.cfg.SessionID,
		Host:       host,
		ResolvedIP: targetIP.String(),
		Port:       port,
		Proto:      "https",
		BytesOut:   bytesOut.Load(),
		BytesIn:    bytesIn.Load(),
		Duration:   time.Since(start),
		Timestamp:  start,
	})
}

func (p *Proxy) handleConnectMITM(
	clientConn net.Conn,
	br *bufio.Reader,
	upstreamConn net.Conn,
	host, resolvedIP string,
	port int,
	start time.Time,
) {
	leafCert, err := p.cfg.TLSCA.MintCert(host)
	if err != nil {
		p.emitFlowAndRecord(FlowEvent{
			SessionID:   p.cfg.SessionID,
			Host:        host,
			ResolvedIP:  resolvedIP,
			Port:        port,
			Proto:       "https",
			Duration:    time.Since(start),
			Uninspected: true,
			Reason:      err.Error(),
			Timestamp:   start,
		})
		return
	}

	bufferedClient := &bufferedConn{Conn: clientConn, r: br}
	tlsClient := tls.Server(bufferedClient, &tls.Config{
		Certificates: []tls.Certificate{leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsClient.Handshake(); err != nil {
		if p.cfg.OnTLSUninspected != nil {
			p.cfg.OnTLSUninspected(host, err.Error())
		}
		p.emitFlowAndRecord(FlowEvent{
			SessionID:   p.cfg.SessionID,
			Host:        host,
			ResolvedIP:  resolvedIP,
			Port:        port,
			Proto:       "https",
			Duration:    time.Since(start),
			Uninspected: true,
			Reason:      "tls_handshake_rejected: " + err.Error(),
			Timestamp:   start,
		})
		return
	}
	defer tlsClient.Close()

	tlsUpstream := tls.Client(upstreamConn, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsUpstream.Handshake(); err != nil {
		if p.cfg.OnTLSUninspected != nil {
			p.cfg.OnTLSUninspected(host, err.Error())
		}
		p.emitFlowAndRecord(FlowEvent{
			SessionID:   p.cfg.SessionID,
			Host:        host,
			ResolvedIP:  resolvedIP,
			Port:        port,
			Proto:       "https",
			Duration:    time.Since(start),
			Uninspected: true,
			Reason:      "upstream_tls_failed: " + err.Error(),
			Timestamp:   start,
		})
		return
	}
	defer tlsUpstream.Close()

	clientReader := bufio.NewReader(tlsClient)
	upstreamReader := bufio.NewReader(tlsUpstream)

	for {
		req, err := http.ReadRequest(clientReader)
		if err != nil {
			return
		}
		reqStart := time.Now()
		var outCounter countingWriter
		var matches []ScanMatch

		if req.Body != nil {
			req.Body = p.wrapScanBody(req.Body, req.Header.Get("Content-Encoding"), &outCounter, &matches)
		}

		if err := req.Write(tlsUpstream); err != nil {
			_ = req.Body.Close()
			return
		}
		_ = req.Body.Close()

		resp, err := http.ReadResponse(upstreamReader, req)
		if err != nil {
			return
		}

		var inCounter countingWriter
		resp.Body = &countingReadCloser{ReadCloser: resp.Body, n: &inCounter}
		err = writeResponseStreaming(tlsClient, resp)
		_ = resp.Body.Close()

		p.emitFlowAndRecord(FlowEvent{
			SessionID:  p.cfg.SessionID,
			Host:       host,
			ResolvedIP: resolvedIP,
			Port:       port,
			Proto:      "https",
			BytesOut:   outCounter.n,
			BytesIn:    inCounter.n,
			Duration:   time.Since(reqStart),
			Matches:    matches,
			Timestamp:  reqStart,
		})
		if err != nil || req.Close || resp.Close {
			return
		}
	}
}

func (p *Proxy) handleHTTP(clientConn net.Conn, req *http.Request) {
	start := time.Now()
	targetURL := req.URL
	if targetURL == nil || targetURL.Host == "" {
		if req.Host == "" {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		targetURL = &url.URL{Scheme: "http", Host: req.Host, Path: req.RequestURI}
	}

	host, port := splitHostPortDefault(targetURL.Host, 80)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	targetIP, err := p.resolveAndCheck(ctx, host)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\n\r\n")
		p.emitBlocked(host, port, "http", err.Error(), start)
		return
	}

	dialAddr := net.JoinHostPort(targetIP.String(), strconv.Itoa(port))
	upstreamConn, err := p.dial(ctx, "tcp", dialAddr)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer upstreamConn.Close()

	var outCounter countingWriter
	var matches []ScanMatch
	if req.Body != nil {
		req.Body = p.wrapScanBody(req.Body, req.Header.Get("Content-Encoding"), &outCounter, &matches)
	}

	// Convert proxy-form URL to origin-form for the upstream server.
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.RequestURI = ""

	if err := req.Write(upstreamConn); err != nil {
		return
	}

	upstreamReader := bufio.NewReader(upstreamConn)
	resp, err := http.ReadResponse(upstreamReader, req)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer resp.Body.Close()

	var inCounter countingWriter
	resp.Close = true
	resp.Body = &countingReadCloser{ReadCloser: resp.Body, n: &inCounter}
	_ = writeResponseStreaming(clientConn, resp)

	p.emitFlowAndRecord(FlowEvent{
		SessionID:  p.cfg.SessionID,
		Host:       host,
		ResolvedIP: targetIP.String(),
		Port:       port,
		Proto:      "http",
		BytesOut:   outCounter.n,
		BytesIn:    inCounter.n,
		Duration:   time.Since(start),
		Matches:    matches,
		Timestamp:  start,
	})
}

func (p *Proxy) wrapScanBody(
	body io.ReadCloser,
	contentEncoding string,
	counter *countingWriter,
	matches *[]ScanMatch,
) io.ReadCloser {
	if p.cfg.Scanner == nil {
		return &countingReadCloser{ReadCloser: body, n: counter}
	}
	return newScanningReadCloser(body, contentEncoding, p.cfg.Scanner, counter, matches)
}

func (p *Proxy) resolveAndCheck(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !p.cfg.AllowPrivateIPs && !p.allowed[strings.ToLower(host)] && IsBlockedIP(ip) {
			return nil, fmt.Errorf("blocked private/loopback/link-local IP %s", ip.String())
		}
		return ip, nil
	}

	lookup := p.cfg.Resolver
	if lookup == nil {
		lookup = func(ctx context.Context, network, h string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, network, h)
		}
	}
	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("dns lookup %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("dns lookup %q: no addresses", host)
	}

	hostAllowed := p.cfg.AllowPrivateIPs || p.allowed[strings.ToLower(host)]
	for _, ip := range ips {
		if !hostAllowed && IsBlockedIP(ip) {
			return nil, fmt.Errorf("host %q resolved to blocked IP %s", host, ip.String())
		}
	}
	return ips[0], nil
}

func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.cfg.DialContext != nil {
		return p.cfg.DialContext(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (p *Proxy) emitBlocked(host string, port int, proto, reason string, ts time.Time) {
	p.emitFlowAndRecord(FlowEvent{
		SessionID: p.cfg.SessionID,
		Host:      host,
		Port:      port,
		Proto:     proto,
		Duration:  time.Since(ts),
		Blocked:   true,
		Reason:    reason,
		Timestamp: ts,
	})
}

func (p *Proxy) emitFlowAndRecord(ev FlowEvent) {
	if p.cfg.OnFlow != nil {
		p.cfg.OnFlow(ev)
	}
	if p.cfg.OnEvent == nil {
		return
	}

	decision := interceptor.DecisionAllow
	if ev.Blocked {
		decision = interceptor.DecisionDeny
	}
	attrs := map[string]string{
		"proto":       ev.Proto,
		"bytes_out":   strconv.FormatInt(ev.BytesOut, 10),
		"bytes_in":    strconv.FormatInt(ev.BytesIn, 10),
		"duration_ms": strconv.FormatInt(ev.Duration.Milliseconds(), 10),
	}
	if ev.ResolvedIP != "" {
		attrs["resolved_ip"] = ev.ResolvedIP
	}
	if ev.Uninspected {
		attrs["tls_status"] = "uninspected"
	}
	if ev.Reason != "" {
		attrs["reason"] = ev.Reason
	}

	p.cfg.OnEvent(interceptor.CallRecord{
		SessionID: p.cfg.SessionID,
		Timestamp: ev.Timestamp,
		Engine:    interceptor.EngineProxy,
		Category:  interceptor.CategoryNetwork,
		Type:      "egress_" + ev.Proto,
		Addr:      ev.Host,
		Port:      uint16(ev.Port),
		DataSize:  int(ev.BytesOut),
		Decision:  decision,
		Attrs:     attrs,
	})

	for _, m := range ev.Matches {
		p.cfg.OnEvent(interceptor.CallRecord{
			SessionID: p.cfg.SessionID,
			Timestamp: ev.Timestamp,
			Engine:    interceptor.EngineProxy,
			Category:  interceptor.CategoryNetwork,
			Type:      "egress_scan_match",
			Addr:      ev.Host,
			Port:      uint16(ev.Port),
			Decision:  interceptor.DecisionAllow,
			Attrs: map[string]string{
				"match_kind":  m.Kind,
				"match_label": m.Label,
				"encoding":    m.Encoding,
			},
		})
	}
}

// IsBlockedIP returns true if ip is loopback, RFC1918 private, link-local
// (including 169.254.169.254 cloud metadata), ULA, multicast, unspecified, or CGNAT.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 CGNAT
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

func splitHostPortDefault(hostPort string, defPort int) (string, int) {
	if !strings.Contains(hostPort, ":") {
		return hostPort, defPort
	}
	// Handle bare IPv6 without port.
	if strings.HasPrefix(hostPort, "[") && strings.HasSuffix(hostPort, "]") {
		return strings.Trim(hostPort, "[]"), defPort
	}
	h, pStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return hostPort, defPort
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 {
		p = defPort
	}
	return h, p
}

// writeResponseStreaming writes resp to w without buffering SSE or chunked bodies.
func writeResponseStreaming(w io.Writer, resp *http.Response) error {
	if err := resp.Write(w); err != nil {
		return err
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

type countingWriter struct {
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

type countingReadCloser struct {
	io.ReadCloser
	n *countingWriter
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		_, _ = c.n.Write(p[:n])
	}
	return n, err
}

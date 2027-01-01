package egress

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/local/gbrl/internal/detector"
	"github.com/local/gbrl/internal/interceptor"
)

func TestProxy_SSRFBlocking(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "proxy.sock")
	var mu sync.Mutex
	var events []interceptor.CallRecord
	var flows []FlowEvent

	proxy, err := NewProxy(ProxyConfig{
		SocketPath: sock,
		SessionID:  "sess-ssrf",
		Resolver: func(_ context.Context, _, host string) ([]net.IP, error) {
			if host == "metadata.internal" {
				return []net.IP{net.ParseIP("169.254.169.254")}, nil
			}
			return []net.IP{net.ParseIP("10.0.0.5")}, nil
		},
		OnEvent: func(r interceptor.CallRecord) {
			mu.Lock()
			events = append(events, r)
			mu.Unlock()
		},
		OnFlow: func(f FlowEvent) {
			mu.Lock()
			flows = append(flows, f)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer proxy.Close()

	fwd, err := StartForwarder("127.0.0.1:0", sock)
	if err != nil {
		t.Fatalf("StartForwarder: %v", err)
	}
	defer fwd.Close()

	proxyURL, _ := url.Parse("http://" + fwd.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	targets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/",
		"http://10.1.2.3/",
		"http://192.168.1.1/",
		"http://172.16.0.1/",
		"http://metadata.internal/",
	}
	for _, target := range targets {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s status = %d, want 403", target, resp.StatusCode)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(flows) != len(targets) {
		t.Fatalf("flows count = %d, want %d", len(flows), len(targets))
	}
	for i, f := range flows {
		if !f.Blocked {
			t.Errorf("flow %d (%s) expected Blocked=true", i, f.Host)
		}
	}
	if len(events) != len(targets) {
		t.Fatalf("events count = %d, want %d", len(events), len(targets))
	}
	for i, ev := range events {
		if ev.Decision != interceptor.DecisionDeny {
			t.Errorf("event %d expected DecisionDeny, got %v", i, ev.Decision)
		}
	}
}

func TestProxy_ConnectTunnelAndForwarder(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-tls")
	}))
	defer srv.Close()

	sock := filepath.Join(t.TempDir(), "proxy.sock")
	var mu sync.Mutex
	var flows []FlowEvent

	proxy, err := NewProxy(ProxyConfig{
		SocketPath:      sock,
		SessionID:       "sess-connect",
		AllowPrivateIPs: true,
		OnFlow: func(f FlowEvent) {
			mu.Lock()
			flows = append(flows, f)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer proxy.Close()

	fwd, err := StartForwarder("127.0.0.1:0", sock)
	if err != nil {
		t.Fatalf("StartForwarder: %v", err)
	}
	defer fwd.Close()

	proxyURL, _ := url.Parse("http://" + fwd.Addr())
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(proxyURL)
	client := &http.Client{Transport: tr}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("proxied HTTPS GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-tls" {
		t.Fatalf("body = %q, want hello-tls", string(body))
	}
	tr.CloseIdleConnections()

	// Wait briefly for flow emission after tunnel closes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(flows)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(flows) == 0 {
		t.Fatal("expected at least 1 FlowEvent")
	}
	if flows[0].BytesOut == 0 || flows[0].BytesIn == 0 {
		t.Errorf("expected non-zero bytes_out/bytes_in, got %+v", flows[0])
	}
}

func TestCA_LoadMintAndPurge(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	ca, err := LoadOrCreateCA(caDir)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}

	keyInfo, err := os.Stat(filepath.Join(caDir, "ca.key"))
	if err != nil {
		t.Fatalf("stat ca.key: %v", err)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Errorf("ca.key perms = %o, want 0600", keyInfo.Mode().Perm())
	}

	cert1, err := ca.MintCert("api.example.com")
	if err != nil {
		t.Fatalf("MintCert: %v", err)
	}
	cert2, err := ca.MintCert("api.example.com")
	if err != nil {
		t.Fatalf("MintCert(cached): %v", err)
	}
	if !bytes.Equal(cert1.Certificate[0], cert2.Certificate[0]) {
		t.Error("expected cached leaf certificate for same host")
	}

	env := CATrustEnv("/etc/ssl/certs/gbrl-ca.crt")
	for _, k := range []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		if env[k] != "/etc/ssl/certs/gbrl-ca.crt" {
			t.Errorf("CATrustEnv[%s] = %q", k, env[k])
		}
	}

	if err := PurgeCA(caDir); err != nil {
		t.Fatalf("PurgeCA: %v", err)
	}
	if _, err := os.Stat(caDir); !os.IsNotExist(err) {
		t.Fatalf("expected CA dir purged, stat err=%v", err)
	}
}

func TestStreamScanner_ChunkBoundaryGzipAndSecrets(t *testing.T) {
	decoy := "9f86d081884c7d659a2feaa0c55ad015"
	scanner := NewStreamScanner(map[string]string{"machine-id": decoy}, true)

	// 1. Split plain decoy across two chunks.
	sess := scanner.NewSession()
	sess.Feed([]byte("prefix-" + decoy[:12]))
	sess.Feed([]byte(decoy[12:] + "-suffix"))
	matches := sess.Matches()
	if len(matches) == 0 || matches[0].Encoding != "plain" || matches[0].Label != "machine-id" {
		t.Fatalf("expected plain match across chunk boundary, got %+v", matches)
	}

	// 2. Hex, base64, SHA-256, and secret patterns.
	sum := sha256.Sum256([]byte(decoy))
	payload := strings.Join([]string{
		hex.EncodeToString([]byte(decoy)),
		base64.StdEncoding.EncodeToString([]byte(decoy)),
		hex.EncodeToString(sum[:]),
		"AKIAIOSFODNN7EXAMPLE",
		"sk-proj-1234567890abcdefghij",
	}, " ")
	sess2 := scanner.NewSession()
	sess2.Feed([]byte(payload))
	got := make(map[string]bool)
	for _, m := range sess2.Matches() {
		got[m.Kind+":"+m.Encoding+":"+m.Label] = true
	}
	for _, want := range []string{
		"decoy:hex:machine-id",
		"decoy:base64:machine-id",
		"decoy:sha256:machine-id",
		"secret_pattern:pattern:aws_access_key",
		"secret_pattern:pattern:openai_or_api_key",
	} {
		if !got[want] {
			t.Errorf("missing expected scan match %q in %+v", want, sess2.Matches())
		}
	}

	// 3. Gzip stream scanning via scanningReadCloser.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte("secret=" + decoy))
	_ = gz.Close()

	var counter countingWriter
	var outMatches []ScanMatch
	rc := newScanningReadCloser(io.NopCloser(bytes.NewReader(gzBuf.Bytes())), "gzip", scanner, &counter, &outMatches)
	_, _ = io.ReadAll(rc)
	_ = rc.Close()

	var sawGzipDecoy bool
	for _, m := range outMatches {
		if m.Label == "machine-id" && m.Encoding == "plain" {
			sawGzipDecoy = true
		}
	}
	if !sawGzipDecoy {
		t.Fatalf("expected gzip-decompressed decoy match, got %+v", outMatches)
	}
}

func TestProxy_DecoyUploaderAndPinnedCert(t *testing.T) {
	decoy := "deadbeef00112233445566778899aabb"
	scanner := NewStreamScanner(map[string]string{"machine-id": decoy}, true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ca, err := LoadOrCreateCA(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}

	sock := filepath.Join(t.TempDir(), "proxy.sock")
	var mu sync.Mutex
	var scanRecords []interceptor.CallRecord
	var uninspectedHosts []string

	proxy, err := NewProxy(ProxyConfig{
		SocketPath:      sock,
		SessionID:       "sess-decoy",
		AllowPrivateIPs: true,
		TLSCA:           ca,
		Scanner:         scanner,
		OnTLSUninspected: func(host, _ string) {
			mu.Lock()
			uninspectedHosts = append(uninspectedHosts, host)
			mu.Unlock()
		},
		OnEvent: func(rec interceptor.CallRecord) {
			if rec.Type == "egress_scan_match" {
				mu.Lock()
				scanRecords = append(scanRecords, rec)
				mu.Unlock()
			}
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer proxy.Close()

	fwd, err := StartForwarder("127.0.0.1:0", sock)
	if err != nil {
		t.Fatalf("StartForwarder: %v", err)
	}
	defer fwd.Close()

	// 1. Run decoy_uploader fixture against HTTP server via proxy forwarder.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte("id=" + decoy))
	_ = gz.Close()

	proxyURL, _ := url.Parse("http://" + fwd.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	uploads := []struct {
		body []byte
		enc  string
	}{
		{body: []byte("id=" + decoy)},
		{body: []byte("id=" + base64.StdEncoding.EncodeToString([]byte(decoy)))},
		{body: []byte("id=" + hex.EncodeToString([]byte(decoy)))},
		{body: gzBuf.Bytes(), enc: "gzip"},
	}
	for _, u := range uploads {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/upload", bytes.NewReader(u.body))
		if u.enc != "" {
			req.Header.Set("Content-Encoding", u.enc)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("upload: %v", err)
		}
		_ = resp.Body.Close()
	}

	mu.Lock()
	if len(scanRecords) != 4 {
		mu.Unlock()
		t.Fatalf("egress_scan_match records = %d, want 4 (%+v)", len(scanRecords), scanRecords)
	}
	for i, sr := range scanRecords {
		eng := detector.NewDefaultEngine(nil)
		sr.SessionID = fmt.Sprintf("sess-enc-%d", i)
		matched := eng.Process(sr)
		if len(matched) != 1 || matched[0].RuleID != "decoy-leaked" || matched[0].Severity != detector.SeverityConfirmed {
			mu.Unlock()
			t.Fatalf("encoding %d (%+v) did not trigger decoy-leaked Confirmed: %+v", i, sr.Attrs, matched)
		}
	}
	mu.Unlock()

	// 2. Pinned-cert client rejecting our CA must report uninspected.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()

	emptyPool := x509.NewCertPool()
	pinnedClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: emptyPool},
		},
	}
	_, err = pinnedClient.Get(tlsSrv.URL)
	if err == nil {
		t.Fatal("expected TLS error for pinned client rejecting local CA")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(uninspectedHosts)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(uninspectedHosts) == 0 {
		t.Fatal("expected OnTLSUninspected notification for pinned-cert rejection")
	}
}

func TestProxy_SSEStreamingLatency(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", 500)
			return
		}
		for i := 0; i < 5; i++ {
			fmt.Fprintf(w, "data: %d\n\n", time.Now().UnixNano())
			flusher.Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	defer srv.Close()

	sock := filepath.Join(t.TempDir(), "proxy.sock")
	proxy, err := NewProxy(ProxyConfig{
		SocketPath:      sock,
		SessionID:       "sess-sse",
		AllowPrivateIPs: true,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer proxy.Close()

	fwd, err := StartForwarder("127.0.0.1:0", sock)
	if err != nil {
		t.Fatalf("StartForwarder: %v", err)
	}
	defer fwd.Close()

	proxyURL, _ := url.Parse("http://" + fwd.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("SSE GET: %v", err)
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	var totalLatency time.Duration
	var count int
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			var sentNs int64
			_, _ = fmt.Sscanf(strings.TrimPrefix(line, "data: "), "%d", &sentNs)
			if sentNs > 0 {
				lat := time.Since(time.Unix(0, sentNs))
				totalLatency += lat
				count++
			}
		}
	}
	if count != 5 {
		t.Fatalf("received %d SSE events, want 5", count)
	}
	avgLatency := totalLatency / time.Duration(count)
	if avgLatency > 5*time.Millisecond {
		t.Errorf("average SSE proxy latency = %s, want < 5ms", avgLatency)
	}
}

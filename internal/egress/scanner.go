package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"regexp"
	"strings"
	"sync"
)

// ScanMatch records a detected identifier or secret pattern in an outbound
// request stream without retaining the raw request body.
type ScanMatch struct {
	Kind     string `json:"kind"`     // "decoy" or "secret_pattern"
	Label    string `json:"label"`    // e.g. "machine-id", "aws_access_key"
	Encoding string `json:"encoding"` // "plain", "hex", "base64", "sha256", "pattern"
}

type scanToken struct {
	label    string
	encoding string
	pattern  []byte
}

var secretPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{label: "aws_access_key", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{label: "openai_or_api_key", re: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)},
	{label: "github_pat", re: regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`)},
	{label: "private_key_pem", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
}

// StreamScanner scans outbound HTTP/TLS request bodies in memory using a
// sliding overlap window and on-the-fly gzip/deflate decompression.
type StreamScanner struct {
	tokens      []scanToken
	maxTokenLen int
	scanSecrets bool
}

// NewStreamScanner precomputes plain, hex, base64, and SHA-256 variants for
// each labeled decoy/identifier value.
func NewStreamScanner(decoys map[string]string, scanSecrets bool) *StreamScanner {
	var tokens []scanToken
	maxLen := 64 // minimum overlap for regex secret patterns

	addToken := func(label, encoding, val string) {
		if val == "" {
			return
		}
		b := []byte(val)
		tokens = append(tokens, scanToken{label: label, encoding: encoding, pattern: b})
		if len(b) > maxLen {
			maxLen = len(b)
		}
	}

	for label, raw := range decoys {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		addToken(label, "plain", trimmed)
		addToken(label, "hex", hex.EncodeToString([]byte(trimmed)))
		addToken(label, "base64", base64.StdEncoding.EncodeToString([]byte(trimmed)))
		if rawB64 := base64.RawStdEncoding.EncodeToString([]byte(trimmed)); rawB64 != "" {
			addToken(label, "base64", rawB64)
		}
		sum := sha256.Sum256([]byte(trimmed))
		addToken(label, "sha256", hex.EncodeToString(sum[:]))
	}

	return &StreamScanner{
		tokens:      tokens,
		maxTokenLen: maxLen,
		scanSecrets: scanSecrets,
	}
}

// ScanSession holds per-stream overlap state for incremental scanning.
type ScanSession struct {
	scanner *StreamScanner
	overlap []byte
	seen    map[string]struct{}
	matches []ScanMatch
	mu      sync.Mutex
}

// NewSession starts a new incremental scan session.
func (s *StreamScanner) NewSession() *ScanSession {
	return &ScanSession{
		scanner: s,
		seen:    make(map[string]struct{}),
	}
}

// Feed scans chunk together with the trailing overlap window from prior chunks.
func (ss *ScanSession) Feed(chunk []byte) {
	if ss == nil || ss.scanner == nil || len(chunk) == 0 {
		return
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()

	buf := make([]byte, 0, len(ss.overlap)+len(chunk))
	buf = append(buf, ss.overlap...)
	buf = append(buf, chunk...)

	for _, tok := range ss.scanner.tokens {
		if bytes.Contains(buf, tok.pattern) {
			ss.recordMatch(ScanMatch{
				Kind:     "decoy",
				Label:    tok.label,
				Encoding: tok.encoding,
			})
		}
	}

	if ss.scanner.scanSecrets {
		for _, sp := range secretPatterns {
			if sp.re.Match(buf) {
				ss.recordMatch(ScanMatch{
					Kind:     "secret_pattern",
					Label:    sp.label,
					Encoding: "pattern",
				})
			}
		}
	}

	overlapLen := ss.scanner.maxTokenLen - 1
	if overlapLen > 0 {
		if len(buf) > overlapLen {
			ss.overlap = append(ss.overlap[:0], buf[len(buf)-overlapLen:]...)
		} else {
			ss.overlap = append(ss.overlap[:0], buf...)
		}
	}
}

func (ss *ScanSession) recordMatch(m ScanMatch) {
	key := m.Kind + ":" + m.Label + ":" + m.Encoding
	if _, ok := ss.seen[key]; ok {
		return
	}
	ss.seen[key] = struct{}{}
	ss.matches = append(ss.matches, m)
}

// Matches returns a copy of all deduplicated matches observed in this stream.
func (ss *ScanSession) Matches() []ScanMatch {
	if ss == nil {
		return nil
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	out := make([]ScanMatch, len(ss.matches))
	copy(out, ss.matches)
	return out
}

// scanningReadCloser wraps an HTTP request body, counts raw bytes, optionally
// decompresses gzip/deflate in memory, and feeds decompressed chunks to ScanSession.
type scanningReadCloser struct {
	orig            io.ReadCloser
	counter         *countingWriter
	sess            *ScanSession
	outMatches      *[]ScanMatch
	contentEncoding string
	pr              *io.PipeReader
	pw              *io.PipeWriter
	decompDone      chan struct{}
	initOnce        sync.Once
}

func newScanningReadCloser(
	orig io.ReadCloser,
	contentEncoding string,
	scanner *StreamScanner,
	counter *countingWriter,
	outMatches *[]ScanMatch,
) io.ReadCloser {
	return &scanningReadCloser{
		orig:            orig,
		counter:         counter,
		sess:            scanner.NewSession(),
		outMatches:      outMatches,
		contentEncoding: strings.ToLower(strings.TrimSpace(contentEncoding)),
	}
}

func (s *scanningReadCloser) startDecompressor(firstChunk []byte) {
	enc := s.contentEncoding
	if enc == "" && len(firstChunk) >= 2 && firstChunk[0] == 0x1f && firstChunk[1] == 0x8b {
		enc = "gzip"
	}
	if enc != "gzip" && enc != "deflate" {
		return
	}

	s.pr, s.pw = io.Pipe()
	s.decompDone = make(chan struct{})
	go func() {
		defer close(s.decompDone)
		var r io.Reader
		switch enc {
		case "gzip":
			gz, err := gzip.NewReader(s.pr)
			if err != nil {
				_, _ = io.Copy(io.Discard, s.pr)
				return
			}
			defer gz.Close()
			r = gz
		case "deflate":
			fl := flate.NewReader(s.pr)
			defer fl.Close()
			r = fl
		}
		buf := make([]byte, 8192)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				s.sess.Feed(buf[:n])
			}
			if err != nil {
				_, _ = io.Copy(io.Discard, s.pr)
				return
			}
		}
	}()
}

func (s *scanningReadCloser) Read(p []byte) (int, error) {
	n, err := s.orig.Read(p)
	if n > 0 {
		chunk := p[:n]
		_, _ = s.counter.Write(chunk)

		s.initOnce.Do(func() {
			s.startDecompressor(chunk)
		})

		// Always scan raw bytes as well (e.g. if payload is plain or base64).
		s.sess.Feed(chunk)
		if s.pw != nil {
			_, _ = s.pw.Write(chunk)
		}
	}
	if err == io.EOF {
		s.finish()
	}
	return n, err
}

func (s *scanningReadCloser) finish() {
	if s.pw != nil {
		_ = s.pw.Close()
		s.pw = nil
	}
	if s.decompDone != nil {
		<-s.decompDone
		s.decompDone = nil
	}
	if s.outMatches != nil {
		*s.outMatches = s.sess.Matches()
	}
}

func (s *scanningReadCloser) Close() error {
	s.finish()
	return s.orig.Close()
}

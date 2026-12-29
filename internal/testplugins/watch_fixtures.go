package testplugins

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

// HarmlessScript writes a benign executable shell script into dir and returns
// its path. It only writes a short message to stdout.
func HarmlessScript(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "harmless_watch_fixture.sh")
	body := "#!/bin/sh\necho gbrl-harmless-fixture\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatalf("write harmless script: %v", err)
	}
	return p
}

// HarmlessDecoySet creates harmless placeholder decoy files inside dir and
// returns their paths for testing LaunchSpec.Decoys.
func HarmlessDecoySet(t *testing.T, dir string) []string {
	t.Helper()
	names := []string{"decoy_token.txt", "decoy_config.env"}
	paths := make([]string, 0, len(names))
	for _, name := range names {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("GBRL_HARMLESS_DECOY_FIXTURE\n"), 0o600); err != nil {
			t.Fatalf("write decoy %s: %v", name, err)
		}
		paths = append(paths, p)
	}
	return paths
}

// MockCaptureBackend is a harmless in-memory capture.Backend fixture that emits
// deterministic v2 CallRecord events for testing session pipelines.
type MockCaptureBackend struct {
	Caps   capture.Capabilities
	Events []interceptor.CallRecord
	Lost   uint64
}

// Preflight returns the configured capabilities.
func (m *MockCaptureBackend) Preflight(_ context.Context) (capture.Capabilities, error) {
	if m.Caps == nil {
		return capture.Capabilities{"fs": capture.SignalFull, "net": capture.SignalBlind}, nil
	}
	return m.Caps, nil
}

// Start returns a MockCaptureSession pre-populated with m.Events (or a default
// harmless openat/write pair if m.Events is empty).
func (m *MockCaptureBackend) Start(_ context.Context, spec capture.LaunchSpec) (capture.Session, error) {
	recs := m.Events
	if len(recs) == 0 {
		recs = []interceptor.CallRecord{
			{
				SchemaVersion: interceptor.CallRecordSchemaVersion,
				Seq:           1,
				Timestamp:     time.Now().UTC(),
				Engine:        interceptor.EngineMock,
				PID:           1001,
				PPID:          1,
				Comm:          filepath.Base(spec.Command),
				Type:          "openat",
				Path:          spec.Command,
				Decision:      interceptor.DecisionAllow,
			},
			{
				SchemaVersion: interceptor.CallRecordSchemaVersion,
				Seq:           2,
				Timestamp:     time.Now().UTC(),
				Engine:        interceptor.EngineMock,
				PID:           1001,
				PPID:          1,
				Comm:          filepath.Base(spec.Command),
				Type:          "write",
				FD:            1,
				DataSize:      22,
				Decision:      interceptor.DecisionAllow,
			},
		}
	}

	ch := make(chan interceptor.CallRecord, len(recs))
	for _, r := range recs {
		ch <- r
	}
	close(ch)
	return &MockCaptureSession{events: ch, lost: m.Lost}, nil
}

// MockCaptureSession is the capture.Session returned by MockCaptureBackend.
type MockCaptureSession struct {
	events chan interceptor.CallRecord
	lost   uint64
}

func (s *MockCaptureSession) Events() <-chan interceptor.CallRecord { return s.events }
func (s *MockCaptureSession) Lost() uint64                         { return s.lost }
func (s *MockCaptureSession) Stop(_ context.Context) error         { return nil }

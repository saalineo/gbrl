package capture

import (
	"context"
	"testing"

	"github.com/local/gbrl/internal/interceptor"
)

func TestSignalLevelString(t *testing.T) {
	tests := []struct {
		name string
		lvl  SignalLevel
		want string
	}{
		{name: "full", lvl: SignalFull, want: "full"},
		{name: "partial", lvl: SignalPartial, want: "partial"},
		{name: "blind", lvl: SignalBlind, want: "blind"},
		{name: "empty defaults to blind", lvl: SignalLevel(""), want: "blind"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.lvl.String(); got != tc.want {
				t.Fatalf("SignalLevel.String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCapabilitiesStringAndLevel(t *testing.T) {
	tests := []struct {
		name     string
		caps     Capabilities
		wantStr  string
		query    string
		wantLvl  SignalLevel
	}{
		{
			name:    "nil capabilities",
			caps:    nil,
			wantStr: "none",
			query:   "fs",
			wantLvl: SignalBlind,
		},
		{
			name:    "empty capabilities",
			caps:    Capabilities{},
			wantStr: "none",
			query:   "net",
			wantLvl: SignalBlind,
		},
		{
			name:    "single domain",
			caps:    Capabilities{"fs": SignalFull},
			wantStr: "fs=full",
			query:   "fs",
			wantLvl: SignalFull,
		},
		{
			name: "multiple domains sorted deterministically",
			caps: Capabilities{
				"proc": SignalBlind,
				"fs":   SignalFull,
				"net":  SignalPartial,
			},
			wantStr: "fs=full, net=partial, proc=blind",
			query:   "net",
			wantLvl: SignalPartial,
		},
		{
			name:    "missing domain defaults to blind",
			caps:    Capabilities{"fs": SignalFull},
			wantStr: "fs=full",
			query:   "timing",
			wantLvl: SignalBlind,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.caps.String(); got != tc.wantStr {
				t.Fatalf("Capabilities.String() = %q, want %q", got, tc.wantStr)
			}
			if got := tc.caps.Level(tc.query); got != tc.wantLvl {
				t.Fatalf("Capabilities.Level(%q) = %q, want %q", tc.query, got, tc.wantLvl)
			}
		})
	}
}

type stubSession struct {
	events chan interceptor.CallRecord
	lost   uint64
}

func (s *stubSession) Events() <-chan interceptor.CallRecord { return s.events }
func (s *stubSession) Lost() uint64                         { return s.lost }
func (s *stubSession) Stop(_ context.Context) error {
	close(s.events)
	return nil
}

type stubBackend struct {
	caps Capabilities
}

func (b *stubBackend) Preflight(_ context.Context) (Capabilities, error) {
	return b.caps, nil
}

func (b *stubBackend) Start(_ context.Context, _ LaunchSpec) (Session, error) {
	ch := make(chan interceptor.CallRecord, 1)
	ch <- interceptor.CallRecord{Type: "openat", Path: "/tmp/test"}
	return &stubSession{events: ch, lost: 0}, nil
}

func TestBackendAndSessionContracts(t *testing.T) {
	var backend Backend = &stubBackend{
		caps: Capabilities{"fs": SignalFull, "net": SignalPartial},
	}

	ctx := context.Background()
	caps, err := backend.Preflight(ctx)
	if err != nil {
		t.Fatalf("Preflight() error = %v", err)
	}
	if got := caps.String(); got != "fs=full, net=partial" {
		t.Fatalf("Preflight() caps = %q, want %q", got, "fs=full, net=partial")
	}

	sess, err := backend.Start(ctx, LaunchSpec{
		Command: "/bin/echo",
		Args:    []string{"hello"},
		WorkDir: "/tmp",
		Env:     []string{"FOO=bar"},
		Profile: "default",
		Decoys:  []string{"/tmp/decoy.txt"},
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	rec := <-sess.Events()
	if rec.Type != "openat" || rec.Path != "/tmp/test" {
		t.Fatalf("unexpected CallRecord: %+v", rec)
	}
	if sess.Lost() != 0 {
		t.Fatalf("Lost() = %d, want 0", sess.Lost())
	}
	if err := sess.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
}

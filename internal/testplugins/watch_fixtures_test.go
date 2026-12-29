package testplugins

import (
	"context"
	"os"
	"testing"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/session"
)

func TestWatchFixtures_HarmlessAndMockSession(t *testing.T) {
	dir := t.TempDir()
	script := HarmlessScript(t, dir)
	if info, err := os.Stat(script); err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("expected executable harmless script at %s, err=%v", script, err)
	}

	decoys := HarmlessDecoySet(t, dir)
	if len(decoys) != 2 {
		t.Fatalf("got %d decoys, want 2", len(decoys))
	}

	mgr := &session.Manager{Backend: &MockCaptureBackend{}}
	sum, err := mgr.Run(context.Background(), capture.LaunchSpec{
		Command: script,
		WorkDir: dir,
		Profile: "default",
		Decoys:  decoys,
	})
	if err != nil {
		t.Fatalf("session.Manager.Run() error = %v", err)
	}
	if len(sum.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(sum.Events))
	}
	if sum.Capabilities.Level("fs") != capture.SignalFull {
		t.Fatalf("fs capability = %q, want full", sum.Capabilities.Level("fs"))
	}
}

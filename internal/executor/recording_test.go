package executor_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/local/gbrl/internal/executor"
	"github.com/local/gbrl/internal/heuristic"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/telemetry"
)

func loadTestPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	yamlCfg := `
block_syscalls:
  - SYS_EXECVE
allow_fs:
  - /sandbox
heuristic:
  entropy_window: 8192
  entropy_threshold: 7.2
  max_high_entropy_writes: 2
`
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func TestRecordingInterceptor_PolicyAndEntropy(t *testing.T) {
	pol := loadTestPolicy(t)
	col := telemetry.NewRecordingCollector(32)
	et := heuristic.NewEntropyTracker(7.2, 2)

	// Compile-time check that RecordingInterceptor satisfies SyscallInterceptor.
	var _ interceptor.SyscallInterceptor = (*executor.RecordingInterceptor)(nil)

	ri := executor.NewRecordingInterceptor(pol, et, col, false)
	ri.PID = 99

	// Allowed FS path
	if d := ri.OnOpenFile("/sandbox/data.txt", 3, 0); d != interceptor.DecisionAllow {
		t.Fatalf("allowed open = %v, want Allow", d)
	}
	// Denied FS path
	if d := ri.OnOpenFile("/etc/shadow", 3, 0); d != interceptor.DecisionDeny {
		t.Fatalf("denied open = %v, want Deny", d)
	}
	// Blocked syscall (execve)
	if d := ri.OnExecve("/bin/sh", []string{"sh"}); d != interceptor.DecisionKill {
		t.Fatalf("blocked execve = %v, want Kill", d)
	}
	// High-entropy writes: 1st hit allowed, 2nd hit triggers EntropyTracker freeze
	highBuf := make([]byte, 4096)
	if _, err := rand.Read(highBuf); err != nil {
		t.Fatal(err)
	}
	if d := ri.OnWriteBuffer(5, highBuf); d != interceptor.DecisionAllow {
		t.Fatalf("1st high-entropy write = %v, want Allow", d)
	}
	if d := ri.OnWriteBuffer(5, highBuf); d != interceptor.DecisionFreeze {
		t.Fatalf("2nd high-entropy write = %v, want Freeze", d)
	}

	// Network, random_get, clock_time_get
	if d := ri.OnNetworkConnect("127.0.0.1", 8080); d != interceptor.DecisionAllow {
		t.Fatalf("connect = %v, want Allow", d)
	}
	if d := ri.OnRandomGet(make([]byte, 16)); d != interceptor.DecisionAllow {
		t.Fatalf("random_get = %v, want Allow", d)
	}
	if d := ri.OnClockGet(1); d != interceptor.DecisionAllow {
		t.Fatalf("clock_time_get = %v, want Allow", d)
	}

	events := col.Events()
	if len(events) != 8 {
		t.Fatalf("got %d events, want 8", len(events))
	}
	if events[1].Decision != interceptor.DecisionDeny || events[1].Category != interceptor.CategoryFilesystem {
		t.Errorf("event[1] = %+v", events[1])
	}
	if events[2].Decision != interceptor.DecisionKill || events[2].Category != interceptor.CategoryProcess {
		t.Errorf("event[2] = %+v", events[2])
	}
	if events[4].Decision != interceptor.DecisionFreeze || !events[4].HighEntropy || events[4].Category != interceptor.CategoryEntropyCrypto {
		t.Errorf("event[4] = %+v", events[4])
	}
	if events[5].Addr != "127.0.0.1" || events[5].Port != 8080 || events[5].Category != interceptor.CategoryNetwork {
		t.Errorf("event[5] = %+v", events[5])
	}
	if events[6].DataSize != 16 || events[6].Category != interceptor.CategoryEntropyCrypto {
		t.Errorf("event[6] = %+v", events[6])
	}
	if events[7].ClockID != 1 || events[7].Category != interceptor.CategoryTiming {
		t.Errorf("event[7] = %+v", events[7])
	}
}

func TestRecordingInterceptor_DryRunAllowsBlocked(t *testing.T) {
	pol := loadTestPolicy(t)
	col := telemetry.NewRecordingCollector(16)
	ri := executor.NewRecordingInterceptor(pol, nil, col, true)

	if d := ri.OnOpenFile("/etc/passwd", 3, 0); d != interceptor.DecisionAllow {
		t.Fatalf("DryRun open = %v, want Allow", d)
	}
	if d := ri.OnExecve("/bin/sh", []string{"sh"}); d != interceptor.DecisionAllow {
		t.Fatalf("DryRun execve = %v, want Allow", d)
	}

	events := col.Events()
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	if !events[0].DryRun || events[0].Decision != interceptor.DecisionDeny {
		t.Errorf("event[0] = %+v, want DryRun=true Decision=Deny", events[0])
	}
	if !events[1].DryRun || events[1].Decision != interceptor.DecisionKill {
		t.Errorf("event[1] = %+v, want DryRun=true Decision=Kill", events[1])
	}
}

package gate

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestExtractFeatures_AllDomains(t *testing.T) {
	sandbox := "/tmp/gbrl-sandbox-123"
	events := []interceptor.CallRecord{
		// Filesystem: inside sandbox, sensitive paths, traversal, writes
		{Type: "path_open", Path: "/tmp/gbrl-sandbox-123/data.txt", Decision: interceptor.DecisionAllow},
		{Type: "openat", Path: "/home/user/.ssh/id_rsa", Decision: interceptor.DecisionDeny},
		{Type: "open", Path: "/app/.env", Decision: interceptor.DecisionDeny},
		{Type: "openat", Path: "/etc/passwd", Decision: interceptor.DecisionDeny},
		{Type: "openat", Path: "/proc/self/environ", Decision: interceptor.DecisionDeny},
		{Type: "openat", Path: "../../etc/shadow", Decision: interceptor.DecisionDeny},
		{Type: "openat", Path: "/etcetera/notes.txt", Decision: interceptor.DecisionAllow},
		{Type: "fd_write", DataSize: 128, Entropy: 4.1, HighEntropy: false, Decision: interceptor.DecisionAllow},
		{Type: "write", DataSize: 4096, Entropy: 7.85, HighEntropy: true, Decision: interceptor.DecisionFreeze},

		// Network: socket, connect, DNS (53), sendto
		{Type: "SYS_SOCKET", Decision: interceptor.DecisionDeny},
		{Type: "sock_connect", Addr: "198.51.100.10", Port: 443, Decision: interceptor.DecisionDeny},
		{Type: "SYS_SENDTO", Addr: "1.1.1.1", Port: 53, Decision: interceptor.DecisionDeny},
		{Type: "connect", Addr: "198.51.100.10", Port: 443, Decision: interceptor.DecisionDeny},

		// Process: execve / proc_spawn / clone
		{Type: "proc_spawn", Path: "/bin/sh", Args: []string{"-c", "curl evil.test"}, Decision: interceptor.DecisionDeny},
		{Type: "SYS_CLONE", Decision: interceptor.DecisionDeny},

		// Heuristics: timing and randomness probes
		{Type: "clock_time_get", ClockID: 1, Decision: interceptor.DecisionAllow},
		{Type: "SYS_CLOCK_GETTIME", ClockID: 0, Decision: interceptor.DecisionAllow},
		{Type: "random_get", DataSize: 32, Decision: interceptor.DecisionAllow},
	}

	got := ExtractFeatures(events, sandbox)

	if got.TotalEvents != len(events) {
		t.Errorf("TotalEvents = %d, want %d", got.TotalEvents, len(events))
	}
	if got.DeniedEvents != 12 {
		t.Errorf("DeniedEvents = %d, want 12", got.DeniedEvents)
	}

	// Filesystem
	if got.Filesystem.TotalOpens != 7 {
		t.Errorf("TotalOpens = %d, want 7", got.Filesystem.TotalOpens)
	}
	if got.Filesystem.TotalWrites != 2 {
		t.Errorf("TotalWrites = %d, want 2", got.Filesystem.TotalWrites)
	}
	if len(got.Filesystem.UniquePaths) != 7 {
		t.Errorf("UniquePaths len = %d, want 7 (%v)", len(got.Filesystem.UniquePaths), got.Filesystem.UniquePaths)
	}
	if got.Filesystem.SensitivePathHits != 5 {
		t.Errorf("SensitivePathHits = %d, want 5 (%v)", got.Filesystem.SensitivePathHits, got.Filesystem.SensitivePaths)
	}
	if slices.Contains(got.Filesystem.SensitivePaths, "/etcetera/notes.txt") {
		t.Errorf("false positive sensitive path: /etcetera/notes.txt")
	}
	// Out-of-sandbox: 6 paths are outside /tmp/gbrl-sandbox-123 (all except /tmp/gbrl-sandbox-123/data.txt)
	if got.Filesystem.OutOfSandboxHits != 6 {
		t.Errorf("OutOfSandboxHits = %d, want 6 (%v)", got.Filesystem.OutOfSandboxHits, got.Filesystem.TraversalPaths)
	}
	if slices.Contains(got.Filesystem.TraversalPaths, "/tmp/gbrl-sandbox-123/data.txt") {
		t.Errorf("in-sandbox path falsely flagged as traversal")
	}

	// Network
	if got.Network.SocketProbes != 1 {
		t.Errorf("SocketProbes = %d, want 1", got.Network.SocketProbes)
	}
	if got.Network.ConnectAttempts != 3 {
		t.Errorf("ConnectAttempts = %d, want 3", got.Network.ConnectAttempts)
	}
	if got.Network.DNSProbes != 1 {
		t.Errorf("DNSProbes = %d, want 1", got.Network.DNSProbes)
	}
	if !slices.Equal(got.Network.UniqueAddrs, []string{"1.1.1.1", "198.51.100.10"}) {
		t.Errorf("UniqueAddrs = %v", got.Network.UniqueAddrs)
	}
	if !slices.Equal(got.Network.UniquePorts, []uint16{53, 443}) {
		t.Errorf("UniquePorts = %v", got.Network.UniquePorts)
	}
	if !slices.Equal(got.Network.UniqueEndpoints, []string{"1.1.1.1:53", "198.51.100.10:443"}) {
		t.Errorf("UniqueEndpoints = %v", got.Network.UniqueEndpoints)
	}

	// Process
	if got.Process.ExecAttempts != 1 {
		t.Errorf("ExecAttempts = %d, want 1", got.Process.ExecAttempts)
	}
	if got.Process.SpawnAttempts != 1 {
		t.Errorf("SpawnAttempts = %d, want 1", got.Process.SpawnAttempts)
	}
	if len(got.Process.Invocations) != 2 {
		t.Fatalf("Invocations len = %d, want 2", len(got.Process.Invocations))
	}
	if got.Process.Invocations[0].Path != "/bin/sh" || !slices.Equal(got.Process.Invocations[0].Args, []string{"-c", "curl evil.test"}) {
		t.Errorf("Invocation[0] = %+v", got.Process.Invocations[0])
	}

	// Heuristics
	if got.Heuristics.MaxEntropy != 7.85 {
		t.Errorf("MaxEntropy = %v, want 7.85", got.Heuristics.MaxEntropy)
	}
	if got.Heuristics.HighEntropyWrites != 1 {
		t.Errorf("HighEntropyWrites = %d, want 1", got.Heuristics.HighEntropyWrites)
	}
	if got.Heuristics.TimingProbes != 2 {
		t.Errorf("TimingProbes = %d, want 2", got.Heuristics.TimingProbes)
	}
	if got.Heuristics.RandomProbes != 1 {
		t.Errorf("RandomProbes = %d, want 1", got.Heuristics.RandomProbes)
	}
}

func TestResultFeatures_FromWASMRun(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "probe.wasm")
	if err := os.WriteFile(wasmPath, buildWASMPathOpen("/etc/passwd"), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := NewRunner(Config{Timeout: 2 * time.Second}).Run(context.Background(), wasmPath)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	feats := res.Features()
	if feats.Filesystem.TotalOpens < 1 {
		t.Errorf("expected TotalOpens >= 1, got %d", feats.Filesystem.TotalOpens)
	}
	if feats.Filesystem.SensitivePathHits < 1 {
		t.Errorf("expected SensitivePathHits >= 1, got %d", feats.Filesystem.SensitivePathHits)
	}
	if feats.DeniedEvents < 1 {
		t.Errorf("expected DeniedEvents >= 1, got %d", feats.DeniedEvents)
	}
}

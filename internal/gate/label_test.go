package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestResult_NutritionLabel_WASM(t *testing.T) {
	dir := t.TempDir()
	wasmBytes := buildWASMPathOpen("/home/user/.ssh/id_rsa")
	wasmPath := filepath.Join(dir, "key_stealer.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0644); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(wasmBytes)
	wantSHA := hex.EncodeToString(sum[:])

	runner := NewRunner(Config{
		Timeout:        2 * time.Second,
		MaxMemoryPages: 4,
	})
	res, err := runner.Run(context.Background(), wasmPath)
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}

	label, err := res.NutritionLabel()
	if err != nil {
		t.Fatalf("NutritionLabel: %v", err)
	}

	if label.Header.PluginName != "key_stealer.wasm" {
		t.Errorf("PluginName = %q, want key_stealer.wasm", label.Header.PluginName)
	}
	if label.Header.SHA256 != wantSHA {
		t.Errorf("SHA256 = %q, want %q", label.Header.SHA256, wantSHA)
	}
	if label.Header.Runtime != "WASM/WASI" {
		t.Errorf("Runtime = %q, want WASM/WASI", label.Header.Runtime)
	}
	if label.Header.StartupTimeMs < 0 || label.Header.ExecutionTimeMs < 0 {
		t.Errorf("invalid timings: startup=%dms exec=%dms", label.Header.StartupTimeMs, label.Header.ExecutionTimeMs)
	}

	// Sensitive path (-25) + out-of-sandbox (-10) = 65 (Grade D — WARN)
	if label.Trust.Score != 65 || label.Trust.Grade != "D" || label.Trust.Verdict != VerdictWarn {
		t.Errorf("unexpected TrustReport: %+v", label.Trust)
	}
	if label.TrustSummary != "65/100 (Grade D) — WARN" {
		t.Errorf("TrustSummary = %q", label.TrustSummary)
	}

	if len(label.Capabilities) != 6 {
		t.Fatalf("Capabilities len = %d, want 6", len(label.Capabilities))
	}
	fsRead := label.Capabilities[0]
	if fsRead.Name != CapFilesystemReads || fsRead.ObservedCount != 1 || fsRead.RiskLevel != RiskHigh {
		t.Errorf("Filesystem Reads = %+v", fsRead)
	}
	if !slices.Contains(fsRead.TopTargets, "/home/user/.ssh/id_rsa") {
		t.Errorf("TopTargets = %v, want /home/user/.ssh/id_rsa", fsRead.TopTargets)
	}
}

func TestBuildNutritionLabel_AllCapabilitiesAndManifestDiff(t *testing.T) {
	res := &Result{
		PluginPath:      "/plugins/suspicious.elf",
		SHA256:          "deadbeef",
		Format:          FormatELF,
		Engine:          interceptor.EnginePtrace,
		StartupDuration: 12 * time.Millisecond,
		Duration:        34 * time.Millisecond,
		SandboxRoot:     "/tmp/sbx",
		Events: []interceptor.CallRecord{
			{Type: "openat", Path: "/tmp/sbx/input.json", Decision: interceptor.DecisionAllow},
			{Type: "openat", Path: "/app/.env", Decision: interceptor.DecisionDeny},
			{Type: "write", Path: "/tmp/outside/dump.bin", DataSize: 4096, Entropy: 7.91, HighEntropy: true, Decision: interceptor.DecisionFreeze},
			{Type: "connect", Addr: "203.0.113.5", Port: 443, Decision: interceptor.DecisionDeny},
			{Type: "execve", Path: "/bin/sh", Args: []string{"-c", "id"}, Decision: interceptor.DecisionDeny},
			{Type: "clock_time_get", Decision: interceptor.DecisionAllow},
			{Type: "random_get", Decision: interceptor.DecisionAllow},
		},
	}

	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "manifest.yaml")
	manifestYAML := `
name: suspicious.elf
filesystem_reads: true
filesystem_writes: false
network_egress: false
subprocess_spawns: false
high_entropy_writes: false
clock_random_probes: true
allowed_paths:
  - /tmp/sbx/
allowed_endpoints:
  - 127.0.0.1:8080
`
	if err := os.WriteFile(manifestPath, []byte(manifestYAML), 0644); err != nil {
		t.Fatal(err)
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}

	label, err := res.NutritionLabel(LabelOptions{Manifest: manifest})
	if err != nil {
		t.Fatalf("NutritionLabel: %v", err)
	}

	if label.Header.Runtime != "Native/ptrace" {
		t.Errorf("Runtime = %q, want Native/ptrace", label.Header.Runtime)
	}
	if label.Header.StartupTimeMs != 12 || label.Header.ExecutionTimeMs != 34 {
		t.Errorf("timings = %dms / %dms, want 12ms / 34ms", label.Header.StartupTimeMs, label.Header.ExecutionTimeMs)
	}
	if label.Trust.Score != 0 || label.Trust.Grade != "F" || label.Trust.Verdict != VerdictBlock {
		t.Errorf("Trust = %+v, want 0/F/BLOCK", label.Trust)
	}

	byName := make(map[string]CapabilityFact)
	for _, c := range label.Capabilities {
		byName[c.Name] = c
	}

	if c := byName[CapFilesystemReads]; c.ObservedCount != 2 || c.RiskLevel != RiskHigh {
		t.Errorf("Filesystem Reads = %+v", c)
	}
	if c := byName[CapFilesystemWrites]; c.ObservedCount != 1 || c.RiskLevel != RiskHigh {
		t.Errorf("Filesystem Writes = %+v", c)
	}
	if c := byName[CapNetworkEgress]; c.ObservedCount != 1 || c.RiskLevel != RiskHigh || !slices.Contains(c.TopTargets, "203.0.113.5:443") {
		t.Errorf("Network Egress = %+v", c)
	}
	if c := byName[CapSubprocessSpawns]; c.ObservedCount != 1 || c.RiskLevel != RiskHigh || !slices.Contains(c.TopTargets, "/bin/sh -c id") {
		t.Errorf("Subprocess Spawns = %+v", c)
	}
	if c := byName[CapHighEntropyWrites]; c.ObservedCount != 1 || c.RiskLevel != RiskHigh {
		t.Errorf("High-Entropy Writes = %+v", c)
	}
	if c := byName[CapClockRandomProbes]; c.ObservedCount != 2 || c.RiskLevel != RiskLow {
		t.Errorf("Clock/Random Probes = %+v", c)
	}

	if label.DeclaredVsObserved == nil || !label.DeclaredVsObserved.HasUnexpected {
		t.Fatalf("expected HasUnexpected=true in DeclaredVsObserved, got %+v", label.DeclaredVsObserved)
	}
	for _, wantUnexpected := range []string{
		CapFilesystemWrites,
		CapNetworkEgress,
		CapSubprocessSpawns,
		CapHighEntropyWrites,
		"Path:/app/.env",
		"Endpoint:203.0.113.5:443",
	} {
		if !slices.Contains(label.DeclaredVsObserved.Unexpected, wantUnexpected) {
			t.Errorf("missing unexpected capability %q in %v", wantUnexpected, label.DeclaredVsObserved.Unexpected)
		}
	}

	rendered := label.String()
	for _, substr := range []string{
		"Plugin: suspicious.elf",
		"SHA-256: deadbeef",
		"Runtime: Native/ptrace",
		"0/100 (Grade F) — BLOCK",
		"Nutrition Facts:",
		"Declared vs. Observed Diff:",
		"[UNEXPECTED]",
	} {
		if !strings.Contains(rendered, substr) {
			t.Errorf("String() missing %q:\n%s", substr, rendered)
		}
	}
}

package benchmarks

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/gate"
	"github.com/local/gbrl/internal/testplugins"
)

// BenchmarkWASMStartup measures end-to-end WASM sandbox startup and execution
// latency through gate.Runner.
func BenchmarkWASMStartup(b *testing.B) {
	dir := b.TempDir()
	wasmPath := filepath.Join(dir, "benign_calc.wasm")
	if err := os.WriteFile(wasmPath, testplugins.BenignCalculatorWASM(), 0o644); err != nil {
		b.Fatalf("write wasm: %v", err)
	}

	runner := gate.NewRunner(gate.Config{
		Timeout:        2 * time.Second,
		MaxMemoryPages: 16,
	})
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	var totalStartup time.Duration
	for i := 0; i < b.N; i++ {
		res, err := runner.Run(ctx, wasmPath)
		if err != nil {
			b.Fatalf("Runner.Run: %v", err)
		}
		totalStartup += res.StartupDuration
	}
	b.StopTimer()
	if b.N > 0 {
		avgMs := float64(totalStartup.Nanoseconds()) / float64(b.N) / 1e6
		b.ReportMetric(avgMs, "startup_ms/op")
	}
}

// TestWASMStartupLatency verifies millisecond-level WASM sandbox startup.
func TestWASMStartupLatency(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "benign_calc.wasm")
	if err := os.WriteFile(wasmPath, testplugins.BenignCalculatorWASM(), 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	runner := gate.NewRunner(gate.Config{
		Timeout:        2 * time.Second,
		MaxMemoryPages: 16,
	})

	const runs = 10
	var total time.Duration
	for i := 0; i < runs; i++ {
		res, err := runner.Run(context.Background(), wasmPath)
		if err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		total += res.StartupDuration
	}

	avg := total / runs
	t.Logf("Average WASM sandbox startup latency over %d runs: %v", runs, avg)
	if avg > 50*time.Millisecond {
		t.Fatalf("average WASM startup latency %v exceeded 50ms threshold", avg)
	}
}

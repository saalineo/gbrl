package gate

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestShouldSaveForensicBundle(t *testing.T) {
	cleanRes := &Result{
		SHA256: "aaaa",
		Events: []interceptor.CallRecord{
			{Type: "clock_time_get", Category: interceptor.CategoryTiming, Decision: interceptor.DecisionAllow},
		},
	}
	cleanLabel, err := cleanRes.NutritionLabel()
	if err != nil {
		t.Fatalf("clean NutritionLabel: %v", err)
	}
	if ShouldSaveForensicBundle(cleanLabel, cleanRes) {
		t.Fatalf("expected ShouldSaveForensicBundle=false for clean PASS")
	}

	// Critical violation (sensitive path) even with WARN verdict should trigger bundle.
	critRes := &Result{
		SHA256: "bbbb",
		Events: []interceptor.CallRecord{
			{Type: "path_open", Category: interceptor.CategoryFilesystem, Path: "/etc/shadow", Decision: interceptor.DecisionDeny},
		},
	}
	critLabel, err := critRes.NutritionLabel()
	if err != nil {
		t.Fatalf("crit NutritionLabel: %v", err)
	}
	if !ShouldSaveForensicBundle(critLabel, critRes) {
		t.Fatalf("expected ShouldSaveForensicBundle=true for sensitive path violation")
	}

	// BLOCK verdict without other signals should also trigger bundle.
	blockLabel := NutritionLabel{
		Trust: TrustReport{Verdict: VerdictBlock, Score: 10},
	}
	if !ShouldSaveForensicBundle(blockLabel, nil) {
		t.Fatalf("expected ShouldSaveForensicBundle=true for VerdictBlock")
	}
}

func TestSaveForensicBundle(t *testing.T) {
	auditBase := t.TempDir()
	sha := "deadbeef0123456789abcdef"

	res := &Result{
		PluginPath: "/tmp/evil.wasm",
		SHA256:     sha,
		Format:     FormatWASM,
		Engine:     interceptor.EngineWASM,
		GuestPID:   77,
		Events: []interceptor.CallRecord{
			{
				Timestamp: time.Now().UTC(),
				Engine:    interceptor.EngineWASM,
				PID:       77,
				Category:  interceptor.CategoryFilesystem,
				Type:      "path_open",
				Path:      "/etc/shadow",
				Decision:  interceptor.DecisionDeny,
			},
		},
		WASMMemory: []byte("wasm-linear-memory-contents"),
	}

	label, err := res.NutritionLabel()
	if err != nil {
		t.Fatalf("NutritionLabel: %v", err)
	}

	bundleDir, err := SaveForensicBundle(auditBase, label, res)
	if err != nil {
		t.Fatalf("SaveForensicBundle: %v", err)
	}

	wantDir := filepath.Join(auditBase, sha)
	if bundleDir != wantDir {
		t.Fatalf("bundleDir = %q, want %q", bundleDir, wantDir)
	}

	// Verify CSV syscall trace.
	csvFile, err := os.Open(filepath.Join(bundleDir, ForensicCSVFilename))
	if err != nil {
		t.Fatalf("open syscalls.csv: %v", err)
	}
	defer csvFile.Close()
	rows, err := csv.NewReader(csvFile).ReadAll()
	if err != nil {
		t.Fatalf("read syscalls.csv: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("syscalls.csv rows = %d, want 2", len(rows))
	}

	// Verify JSON Nutrition Label.
	jsonBytes, err := os.ReadFile(filepath.Join(bundleDir, ForensicLabelFilename))
	if err != nil {
		t.Fatalf("read nutrition_label.json: %v", err)
	}
	var rep JSONReport
	if err := json.Unmarshal(jsonBytes, &rep); err != nil {
		t.Fatalf("unmarshal nutrition_label.json: %v", err)
	}
	if rep.NutritionLabel.Header.SHA256 != sha || rep.SyscallSummary.TotalEvents != 1 {
		t.Fatalf("unexpected JSON report: %+v", rep)
	}

	// Verify memory dump.
	memBytes, err := os.ReadFile(filepath.Join(bundleDir, ForensicMemoryFilename))
	if err != nil {
		t.Fatalf("read memory.bin: %v", err)
	}
	if len(memBytes) < 28 || string(memBytes[:4]) != "GBRL" {
		t.Fatalf("invalid memory.bin header: len=%d", len(memBytes))
	}
}

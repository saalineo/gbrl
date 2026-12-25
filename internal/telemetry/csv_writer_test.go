package telemetry

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestWriteCallRecordsCSV(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "syscalls.csv")

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	records := []interceptor.CallRecord{
		{
			Timestamp: now,
			Engine:    interceptor.EngineWASM,
			PID:       42,
			Category:  interceptor.CategoryFilesystem,
			Type:      "path_open",
			SyscallNr: 257,
			Path:      "/etc/shadow",
			DataSize:  12,
			Decision:  interceptor.DecisionDeny,
		},
		{
			Timestamp: now.Add(time.Millisecond),
			Engine:    interceptor.EnginePtrace,
			PID:       99,
			Category:  interceptor.CategoryNetwork,
			Type:      "connect",
			SyscallNr: 42,
			Addr:      "192.0.2.10",
			Port:      443,
			Decision:  interceptor.DecisionKill,
		},
	}

	if err := WriteCallRecordsCSV(csvPath, records); err != nil {
		t.Fatalf("WriteCallRecordsCSV: %v", err)
	}

	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatalf("open csv: %v", err)
	}
	defer f.Close()

	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("read csv: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3 (header + 2 records)", len(rows))
	}
	if rows[0][0] != "timestamp" || rows[0][3] != "syscall_name" || rows[0][12] != "resolved_path" {
		t.Fatalf("unexpected header: %v", rows[0])
	}
	if rows[1][1] != "42" || rows[1][3] != "path_open" || rows[1][11] != "Deny" || rows[1][12] != "/etc/shadow" {
		t.Fatalf("unexpected row 1: %v", rows[1])
	}
	if rows[2][1] != "99" || rows[2][3] != "connect" || rows[2][11] != "Kill" || rows[2][12] != "192.0.2.10:443" {
		t.Fatalf("unexpected row 2: %v", rows[2])
	}
}

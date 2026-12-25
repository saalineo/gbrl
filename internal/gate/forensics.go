package gate

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/memory"
	"github.com/local/gbrl/internal/telemetry"
)

const (
	// ForensicCSVFilename is the filename of the CSV syscall trace inside a forensic bundle.
	ForensicCSVFilename = "syscalls.csv"
	// ForensicLabelFilename is the filename of the JSON Nutrition Label inside a forensic bundle.
	ForensicLabelFilename = "nutrition_label.json"
	// ForensicMemoryFilename is the filename of the memory dump inside a forensic bundle.
	ForensicMemoryFilename = "memory.bin"
)

// DefaultAuditDir returns the default base directory for forensic bundles
// (~/.gbrl/reports).
func DefaultAuditDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("gate: resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".gbrl", "reports"), nil
}

// HasCriticalViolation reports whether the evaluated label or raw execution
// result contains a critical security violation (execve escape, outbound
// network, sensitive path access, out-of-sandbox traversal, high-entropy write
// alarm, or a Kill/Freeze/Dump policy action).
func HasCriticalViolation(label NutritionLabel, res *Result) bool {
	for _, d := range label.Trust.Deductions {
		switch d.Risk {
		case RiskExecveEscape, RiskOutboundNetwork, RiskSensitivePath, RiskEntropyAlarm:
			return true
		}
	}

	if res == nil {
		return false
	}

	for _, ev := range res.Events {
		switch ev.Decision {
		case interceptor.DecisionKill, interceptor.DecisionFreeze, interceptor.DecisionDump:
			return true
		}
	}

	f := res.Features()
	return f.Process.ExecAttempts > 0 ||
		f.Network.ConnectAttempts > 0 ||
		f.Filesystem.SensitivePathHits > 0 ||
		f.Filesystem.OutOfSandboxHits > 0 ||
		f.Heuristics.HighEntropyWrites > 0
}

// ShouldSaveForensicBundle reports whether a forensic bundle should be saved
// for the given NutritionLabel and Result (when verdict is BLOCK or a critical
// violation was triggered).
func ShouldSaveForensicBundle(label NutritionLabel, res *Result) bool {
	return label.Trust.Verdict == VerdictBlock || HasCriticalViolation(label, res)
}

// SaveForensicBundle persists a forensic audit bundle (CSV syscall trace,
// JSON Nutrition Label, and memory dump) into <auditBaseDir>/<sha256>/ and
// returns the bundle directory path. If auditBaseDir is empty, DefaultAuditDir
// is used.
func SaveForensicBundle(auditBaseDir string, label NutritionLabel, res *Result) (string, error) {
	if auditBaseDir == "" {
		var err error
		auditBaseDir, err = DefaultAuditDir()
		if err != nil {
			return "", err
		}
	}

	sha := label.Header.SHA256
	if res != nil && res.SHA256 != "" {
		sha = res.SHA256
	}
	if sha == "" {
		sha = "unknown"
	}

	bundleDir := filepath.Join(auditBaseDir, sha)
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		return "", fmt.Errorf("gate: create forensic bundle dir %q: %w", bundleDir, err)
	}

	var events []interceptor.CallRecord
	if res != nil {
		events = res.Events
	}

	// 1. CSV syscall trace via internal/telemetry/csv_writer.go
	csvPath := filepath.Join(bundleDir, ForensicCSVFilename)
	if err := telemetry.WriteCallRecordsCSV(csvPath, events); err != nil {
		return "", fmt.Errorf("gate: write forensic csv: %w", err)
	}

	// 2. JSON Nutrition Label
	labelPath := filepath.Join(bundleDir, ForensicLabelFilename)
	lf, err := os.Create(labelPath)
	if err != nil {
		return "", fmt.Errorf("gate: create forensic label %q: %w", labelPath, err)
	}
	renderErr := RenderJSON(lf, label, res, RenderOptions{
		IncludeRawEvents:   true,
		ForensicReportPath: bundleDir,
	})
	closeErr := lf.Close()
	if renderErr != nil {
		return "", fmt.Errorf("gate: write forensic label: %w", renderErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("gate: close forensic label: %w", closeErr)
	}

	// 3. Memory dump via internal/memory
	memPath := filepath.Join(bundleDir, ForensicMemoryFilename)
	if res != nil && len(res.NativeMemoryDump) > 0 {
		if err := os.WriteFile(memPath, res.NativeMemoryDump, 0o644); err != nil {
			return "", fmt.Errorf("gate: write forensic memory dump: %w", err)
		}
	} else {
		var (
			pid     int
			wasmMem []byte
		)
		if res != nil {
			pid = int(res.GuestPID)
			wasmMem = res.WASMMemory
		}
		if err := memory.DumpBuffer(pid, 0, "rw-", wasmMem, memPath); err != nil {
			return "", fmt.Errorf("gate: dump forensic memory: %w", err)
		}
	}

	return bundleDir, nil
}

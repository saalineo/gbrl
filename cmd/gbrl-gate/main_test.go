package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/local/gbrl/internal/gate"
)

func wasmSection(id byte, payload []byte) []byte {
	out := []byte{id, byte(len(payload))}
	return append(out, payload...)
}

// buildMinimalWASM builds a minimal valid WASM module with an empty _start.
func buildMinimalWASM() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})
	buf.Write(wasmSection(1, []byte{0x01, 0x60, 0x00, 0x00}))
	buf.Write(wasmSection(3, []byte{0x01, 0x00}))
	buf.Write(wasmSection(7, append(append([]byte{0x01, 0x06}, "_start"...), 0x00, 0x00)))
	body := []byte{0x00, 0x0b}
	buf.Write(wasmSection(10, append([]byte{0x01, byte(len(body))}, body...)))
	return buf.Bytes()
}

// buildWASMPathOpen builds a minimal WASM module that calls path_open on path.
func buildWASMPathOpen(path string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})

	typePayload := []byte{
		0x02,
		0x60, 0x09, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 0x01, 0x7f,
		0x60, 0x00, 0x00,
	}
	buf.Write(wasmSection(1, typePayload))

	modName := "wasi_snapshot_preview1"
	fnName := "path_open"
	var imp []byte
	imp = append(imp, 0x01)
	imp = append(imp, byte(len(modName)))
	imp = append(imp, modName...)
	imp = append(imp, byte(len(fnName)))
	imp = append(imp, fnName...)
	imp = append(imp, 0x00, 0x00)
	buf.Write(wasmSection(2, imp))

	buf.Write(wasmSection(3, []byte{0x01, 0x01}))
	buf.Write(wasmSection(5, []byte{0x01, 0x00, 0x01}))

	var exp []byte
	exp = append(exp, 0x02)
	exp = append(exp, 0x06)
	exp = append(exp, "memory"...)
	exp = append(exp, 0x02, 0x00)
	exp = append(exp, 0x06)
	exp = append(exp, "_start"...)
	exp = append(exp, 0x00, 0x01)
	buf.Write(wasmSection(7, exp))

	body := []byte{
		0x00,
		0x41, 0x03,
		0x41, 0x00,
		0x41, 0x00,
		0x41, byte(len(path)),
		0x41, 0x01,
		0x42, 0x00,
		0x42, 0x00,
		0x41, 0x00,
		0x41, 0x40,
		0x10, 0x00,
		0x1a,
		0x0b,
	}
	buf.Write(wasmSection(10, append([]byte{0x01, byte(len(body))}, body...)))

	var data []byte
	data = append(data, 0x01, 0x00, 0x41, 0x00, 0x0b, byte(len(path)))
	data = append(data, path...)
	buf.Write(wasmSection(11, data))

	return buf.Bytes()
}

func TestRunUsageAndFlagValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "no args", args: nil},
		{name: "invalid min-score negative", args: []string{"--min-score", "-1", "plugin.wasm"}},
		{name: "invalid min-score over 100", args: []string{"--min-score", "101", "plugin.wasm"}},
		{name: "invalid timeout zero", args: []string{"--timeout", "0s", "plugin.wasm"}},
		{name: "missing policy file", args: []string{"--policy", "/nonexistent/policy.yaml", "plugin.wasm"}},
		{name: "missing plugin file", args: []string{"/nonexistent/plugin.wasm"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != gate.ExitError {
				t.Fatalf("run(%v) = %d, want %d (stderr=%q)", tc.args, code, gate.ExitError, stderr.String())
			}
		})
	}
}

func TestRunWASMPassTerminalAndJSON(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "clean.wasm")
	if err := os.WriteFile(wasmPath, buildMinimalWASM(), 0644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	t.Run("terminal label", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--no-color", "--timeout", "2s", wasmPath, "--plugin-arg"}, strings.NewReader(""), &stdout, &stderr)
		if code != gate.ExitPass {
			t.Fatalf("exit code = %d, want %d (stderr=%q)", code, gate.ExitPass, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "BEHAVIORAL NUTRITION LABEL") {
			t.Fatalf("expected nutrition label header in output, got:\n%s", out)
		}
		if !strings.Contains(out, "[PASS] 100/100") {
			t.Fatalf("expected [PASS] 100/100 in output, got:\n%s", out)
		}
	})

	t.Run("json output", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--json", wasmPath}, strings.NewReader(""), &stdout, &stderr)
		if code != gate.ExitPass {
			t.Fatalf("exit code = %d, want %d (stderr=%q)", code, gate.ExitPass, stderr.String())
		}
		var rep gate.JSONReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal json: %v\noutput:\n%s", err, stdout.String())
		}
		if rep.ExitCode != gate.ExitPass || rep.TrustScore.Score != 100 || rep.TrustScore.Verdict != gate.VerdictPass {
			t.Fatalf("unexpected json report: %+v", rep)
		}
	})
}

func TestRunWASMMinScoreWarnAndInstallCmd(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "shadow.wasm")
	// Accessing /etc/shadow triggers sensitive_path (-25) + unexpected_writes/open -> score 65..75.
	if err := os.WriteFile(wasmPath, buildWASMPathOpen("/etc/shadow"), 0644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	// Score is 65 (100 - 25 sensitive_path - 10 unexpected_writes) -> WARN under default profile (min=75, warn=50),
	// or PASS if --min-score 60, or BLOCK if --min-score 90 (Wait: warn cutoff stays 50 unless warn_score changes).
	markerPass := filepath.Join(dir, "installed_pass")
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"--min-score", "60", "--no-color", "--install-cmd", "touch " + markerPass, wasmPath},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if code != gate.ExitPass {
		t.Fatalf("expected PASS with --min-score 60, got %d (stderr=%q)", code, stderr.String())
	}
	if _, err := os.Stat(markerPass); err != nil {
		t.Fatalf("expected install-cmd to create %s on PASS: %v", markerPass, err)
	}

	// With --min-score 80, score 65 is WARN: decline install with "n".
	markerDeclined := filepath.Join(dir, "installed_declined")
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"--min-score", "80", "--no-color", "--install-cmd", "touch " + markerDeclined, wasmPath},
		strings.NewReader("n\n"),
		&stdout,
		&stderr,
	)
	if code != gate.ExitWarn {
		t.Fatalf("expected ExitWarn (%d) when declining on WARN, got %d (stderr=%q)", gate.ExitWarn, code, stderr.String())
	}
	if _, err := os.Stat(markerDeclined); !os.IsNotExist(err) {
		t.Fatalf("expected install-cmd NOT to run when declined on WARN")
	}
	if !strings.Contains(stderr.String(), "[y/N]") {
		t.Fatalf("expected [y/N] prompt on stderr, got %q", stderr.String())
	}

	// With --min-score 80, score 65 is WARN: accept install with "y".
	markerAccepted := filepath.Join(dir, "installed_accepted")
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"--min-score", "80", "--no-color", "--install-cmd", "touch " + markerAccepted, wasmPath},
		strings.NewReader("y\n"),
		&stdout,
		&stderr,
	)
	if code != gate.ExitPass {
		t.Fatalf("expected ExitPass (%d) when confirmed on WARN, got %d (stderr=%q)", gate.ExitPass, code, stderr.String())
	}
	if _, err := os.Stat(markerAccepted); err != nil {
		t.Fatalf("expected install-cmd to create %s when confirmed on WARN: %v", markerAccepted, err)
	}
}

func TestHandleInstallCmdBlock(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "should_not_exist")
	var stdout, stderr bytes.Buffer

	code := handleInstallCmd(
		context.Background(),
		"touch "+marker,
		gate.VerdictBlock,
		20,
		strings.NewReader("y\n"),
		&stdout,
		&stderr,
	)
	if code != gate.ExitBlock {
		t.Fatalf("got exit code %d, want %d", code, gate.ExitBlock)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("expected install-cmd NOT to execute on BLOCK")
	}
}

func TestRunWithPolicyYAML(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "clean.wasm")
	if err := os.WriteFile(wasmPath, buildMinimalWASM(), 0644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	policyPath := filepath.Join("..", "..", "configs", "default_policy.yaml")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--policy", policyPath, "--json", wasmPath}, strings.NewReader(""), &stdout, &stderr)
	if code != gate.ExitPass {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, gate.ExitPass, stderr.String())
	}
}

func TestRunForensicBundleOnBlockAndCleanPass(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	dir := t.TempDir()

	// 1. Clean plugin (PASS) should NOT create a forensic bundle or print report path.
	cleanPath := filepath.Join(dir, "clean.wasm")
	if err := os.WriteFile(cleanPath, buildMinimalWASM(), 0644); err != nil {
		t.Fatalf("write clean wasm: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"--no-color", cleanPath}, strings.NewReader(""), &stdout, &stderr)
	if code != gate.ExitPass {
		t.Fatalf("clean exit code = %d, want %d (stderr=%q)", code, gate.ExitPass, stderr.String())
	}
	if strings.Contains(stdout.String(), "Forensic report saved to:") {
		t.Fatalf("did not expect forensic report line for clean PASS:\n%s", stdout.String())
	}

	// 2. Malicious plugin accessing /etc/shadow with --min-score 90 (or strict) triggers
	//    critical violation + forensic bundle under ~/.gbrl/reports/<sha256>/.
	evilPath := filepath.Join(dir, "evil.wasm")
	if err := os.WriteFile(evilPath, buildWASMPathOpen("/etc/shadow"), 0644); err != nil {
		t.Fatalf("write evil wasm: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--strict", "--no-color", evilPath}, strings.NewReader(""), &stdout, &stderr)
	if code != gate.ExitBlock {
		t.Fatalf("evil exit code = %d, want %d (stderr=%q)", code, gate.ExitBlock, stderr.String())
	}

	out := stdout.String()
	const prefix = "Forensic report saved to: "
	idx := strings.Index(out, prefix)
	if idx == -1 {
		t.Fatalf("expected %q below Nutrition Label, got:\n%s", prefix, out)
	}
	reportPath := strings.TrimSpace(out[idx+len(prefix):])
	expectedParent := filepath.Join(homeDir, ".gbrl", "reports")
	if !strings.HasPrefix(reportPath, expectedParent+string(filepath.Separator)) {
		t.Fatalf("reportPath = %q, want under %q", reportPath, expectedParent)
	}

	for _, name := range []string{gate.ForensicCSVFilename, gate.ForensicLabelFilename, gate.ForensicMemoryFilename} {
		if _, err := os.Stat(filepath.Join(reportPath, name)); err != nil {
			t.Fatalf("expected forensic artifact %s in %s: %v", name, reportPath, err)
		}
	}

	// 3. --json mode with BLOCK should emit valid JSON with forensic_report_path.
	reportDir := t.TempDir()
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--strict", "--json", "--report-dir", reportDir, evilPath}, strings.NewReader(""), &stdout, &stderr)
	if code != gate.ExitBlock {
		t.Fatalf("evil json exit code = %d, want %d (stderr=%q)", code, gate.ExitBlock, stderr.String())
	}
	var rep gate.JSONReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal json: %v\noutput:\n%s", err, stdout.String())
	}
	if rep.ForensicReportPath == "" {
		t.Fatalf("expected forensic_report_path in JSONReport")
	}
	if _, err := os.Stat(filepath.Join(rep.ForensicReportPath, gate.ForensicMemoryFilename)); err != nil {
		t.Fatalf("expected memory.bin in %s: %v", rep.ForensicReportPath, err)
	}
}

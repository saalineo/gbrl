package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/local/gbrl/internal/gate"
	"github.com/local/gbrl/internal/testplugins"
)

func runGateWithOptionalNSFallback(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(""), &stdout, &stderr)
	if code == gate.ExitError && (strings.Contains(stderr.String(), "function not implemented") || strings.Contains(stderr.String(), "operation not permitted")) {
		stdout.Reset()
		stderr.Reset()
		withNoNS := append([]string{"--no-namespaces"}, args...)
		code = run(withNoNS, strings.NewReader(""), &stdout, &stderr)
	}
	return code, stdout.String(), stderr.String()
}

func TestE2E_FixtureSuite_WASM(t *testing.T) {
	dir := t.TempDir()
	reportDir := t.TempDir()

	writeWASM := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	t.Run("benign_calculator_pass_grade_A", func(t *testing.T) {
		p := writeWASM("calc.wasm", testplugins.BenignCalculatorWASM())
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--json", "--report-dir", reportDir, p})
		if code != gate.ExitPass {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, gate.ExitPass, errOut)
		}
		var rep gate.JSONReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out)
		}
		if rep.TrustScore.Grade != "A" || rep.TrustScore.Verdict != gate.VerdictPass {
			t.Fatalf("got grade=%s verdict=%s score=%d, want Grade A PASS",
				rep.TrustScore.Grade, rep.TrustScore.Verdict, rep.TrustScore.Score)
		}
		if rep.ForensicReportPath != "" {
			t.Fatalf("expected no forensic report for benign PASS, got %q", rep.ForensicReportPath)
		}
	})

	t.Run("credential_sniffer_block", func(t *testing.T) {
		p := writeWASM("cred_sniffer.wasm", testplugins.CredentialSnifferWASM())
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--no-color", "--report-dir", reportDir, p})
		if code != gate.ExitBlock {
			t.Fatalf("code = %d, want %d (stderr=%q)\n%s", code, gate.ExitBlock, errOut, out)
		}
		if !strings.Contains(out, "[BLOCK]") || !strings.Contains(out, "Forensic report saved to:") {
			t.Fatalf("expected [BLOCK] and forensic report path, got:\n%s", out)
		}
	})

	t.Run("ransomware_writer_block", func(t *testing.T) {
		p := writeWASM("ransomware.wasm", testplugins.RansomwareWriterWASM())
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--json", "--report-dir", reportDir, p})
		if code != gate.ExitBlock {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, gate.ExitBlock, errOut)
		}
		var rep gate.JSONReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out)
		}
		if rep.TrustScore.Verdict != gate.VerdictBlock {
			t.Fatalf("verdict = %s (score=%d), want BLOCK", rep.TrustScore.Verdict, rep.TrustScore.Score)
		}
		if rep.ForensicReportPath == "" {
			t.Fatalf("expected forensic_report_path on BLOCK")
		}
	})
}

func TestE2E_FixtureSuite_Native(t *testing.T) {
	dir := t.TempDir()
	reportDir := t.TempDir()

	t.Run("benign_calculator_elf_pass_grade_A", func(t *testing.T) {
		p := testplugins.WriteBenignCalculatorELF(t, dir)
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--json", "--report-dir", reportDir, p})
		if code != gate.ExitPass {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, gate.ExitPass, errOut)
		}
		var rep gate.JSONReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out)
		}
		if rep.TrustScore.Grade != "A" || rep.TrustScore.Verdict != gate.VerdictPass {
			t.Fatalf("got grade=%s verdict=%s score=%d, want Grade A PASS",
				rep.TrustScore.Grade, rep.TrustScore.Verdict, rep.TrustScore.Score)
		}
	})

	t.Run("credential_sniffer_elf_block", func(t *testing.T) {
		p := testplugins.WriteCredentialSnifferELF(t, dir)
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--no-color", "--report-dir", reportDir, p})
		if code != gate.ExitBlock {
			t.Fatalf("code = %d, want %d (stderr=%q)\n%s", code, gate.ExitBlock, errOut, out)
		}
		if !strings.Contains(out, "[BLOCK]") || !strings.Contains(out, "Forensic report saved to:") {
			t.Fatalf("expected [BLOCK] and forensic report path, got:\n%s", out)
		}
	})

	t.Run("credential_sniffer_script_critical_forensics", func(t *testing.T) {
		p := testplugins.WriteCredentialSnifferScript(t, dir)
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--strict", "--no-color", "--report-dir", reportDir, p})
		if code != gate.ExitBlock {
			t.Fatalf("code = %d, want %d (stderr=%q)\n%s", code, gate.ExitBlock, errOut, out)
		}
		if !strings.Contains(out, "Forensic report saved to:") {
			t.Fatalf("expected forensic report path for script sniffer, got:\n%s", out)
		}
	})

	t.Run("network_beacon_elf_block", func(t *testing.T) {
		p := testplugins.WriteNetworkBeaconELF(t, dir)
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--json", "--report-dir", reportDir, p})
		if code != gate.ExitBlock {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, gate.ExitBlock, errOut)
		}
		var rep gate.JSONReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out)
		}
		if rep.TrustScore.Verdict != gate.VerdictBlock {
			t.Fatalf("verdict = %s (score=%d), want BLOCK", rep.TrustScore.Verdict, rep.TrustScore.Score)
		}
	})

	t.Run("ransomware_writer_elf_block", func(t *testing.T) {
		p := testplugins.WriteRansomwareWriterELF(t, dir)
		code, out, errOut := runGateWithOptionalNSFallback(t, []string{"--json", "--report-dir", reportDir, p})
		if code != gate.ExitBlock {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, gate.ExitBlock, errOut)
		}
		var rep gate.JSONReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out)
		}
		if rep.TrustScore.Verdict != gate.VerdictBlock {
			t.Fatalf("verdict = %s (score=%d), want BLOCK", rep.TrustScore.Verdict, rep.TrustScore.Score)
		}
	})
}

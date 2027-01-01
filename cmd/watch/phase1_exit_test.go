//go:build linux && amd64

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func hasOuterSeccomp() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:")) != "0"
		}
	}
	return false
}

func TestPhase1Exit_FixturesObserveAndReport(t *testing.T) {
	binDir := t.TempDir()
	watchBin := filepath.Join(binDir, "gbrl-watch")
	if out, err := exec.Command("go", "build", "-o", watchBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build gbrl-watch: %v\n%s", err, out)
	}

	fixtures := []struct {
		name        string
		wantFinding string
	}{
		{name: "fork_tree", wantFinding: ""},
		{name: "id_reader", wantFinding: "identity-cluster"},
		{name: "port_scanner", wantFinding: "local-port-scan"},
		{name: "secret_prober", wantFinding: "secret-access"},
	}

	dbPath := filepath.Join(binDir, "phase1.db")
	rulesDir := filepath.Join("..", "..", "rules")

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			fxBin := filepath.Join(binDir, fx.name)
			fxPkg := filepath.Join("..", "..", "testdata", "fixtures", fx.name)
			if out, err := exec.Command("go", "build", "-o", fxBin, fxPkg).CombinedOutput(); err != nil {
				t.Fatalf("build fixture %s: %v\n%s", fx.name, err, out)
			}

			var out bytes.Buffer
			cmd := exec.Command(watchBin, "run", "--profile", "observe", "-db", dbPath, "-rules-dir", rulesDir, "--", fxBin)
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil {
				t.Fatalf("gbrl-watch run %s failed: %v\n%s", fx.name, err, out.String())
			}

			outStr := out.String()
			if !strings.Contains(outStr, "lost: 0") {
				t.Fatalf("%s: expected lost: 0, got:\n%s", fx.name, outStr)
			}

			var sessID string
			for _, line := range strings.Split(outStr, "\n") {
				if strings.HasPrefix(line, "session: ") {
					sessID = strings.TrimSpace(strings.TrimPrefix(line, "session: "))
					break
				}
			}
			if sessID == "" {
				t.Fatalf("%s: missing session ID in output:\n%s", fx.name, outStr)
			}

			repOut, err := exec.Command(watchBin, "report", "-db", dbPath, sessID).CombinedOutput()
			if err != nil {
				t.Fatalf("gbrl-watch report %s failed: %v\n%s", sessID, err, string(repOut))
			}
			if fx.wantFinding != "" && !strings.Contains(string(repOut), fx.wantFinding) {
				if (fx.name == "id_reader" || fx.name == "secret_prober") && hasOuterSeccomp() {
					t.Skipf("%s: outer seccomp filter (Seccomp: 2) intercepts openat before inner SECCOMP_RET_TRACE", fx.name)
				}
				t.Fatalf("%s: expected finding %q in report:\n%s", fx.name, fx.wantFinding, string(repOut))
			}
		})
	}
}

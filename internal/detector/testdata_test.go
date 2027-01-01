package detector

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/local/gbrl/internal/interceptor"
)

// runFixtureScript executes a fixture script from testdata/fixtures inside dir
// and returns its combined stdout/stderr output.
func runFixtureScript(t *testing.T, fixtureName, dir string) string {
	t.Helper()

	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "testdata", "fixtures", fixtureName))
	if err != nil {
		t.Fatalf("resolve fixture path %q: %v", fixtureName, err)
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("stat fixture %q: %v", scriptPath, err)
	}

	cmd := exec.Command("bash", scriptPath)
	cmd.Dir = dir

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	if err := cmd.Run(); err != nil {
		t.Fatalf("fixture %q failed in %q: %v\noutput:\n%s", fixtureName, dir, err, out.String())
	}
	return out.String()
}

func TestBenignDevFixture(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("benign_dev.sh requires a POSIX bash environment")
	}
	out := runFixtureScript(t, "benign_dev.sh", os.TempDir())
	if !strings.Contains(out, "go version") {
		t.Fatalf("expected 'go version' in fixture output, got:\n%s", out)
	}
	if !strings.Contains(out, "README.md") {
		t.Fatalf("expected 'README.md' in fixture output, got:\n%s", out)
	}
}

func TestClassifier_BenignDevBaseline(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "rules", "classes.yaml")
	clf, err := LoadClassifier(rulesPath)
	if err != nil {
		t.Fatalf("LoadClassifier(%q) error = %v", rulesPath, err)
	}

	benignPaths := []string{
		"/tmp/benign_dev/README.md",
		"/tmp/benign_dev/.git/HEAD",
		"/usr/local/go/bin/go",
		"/home/alice/projects/gbrl/go.mod",
	}

	for _, p := range benignPaths {
		t.Run(p, func(t *testing.T) {
			got := clf.Classify(interceptor.CallRecord{Type: "openat", Path: p})
			if got != "" {
				t.Fatalf("Classify(%q) = %q, want empty class for benign path", p, got)
			}
		})
	}
}

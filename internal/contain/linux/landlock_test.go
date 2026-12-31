//go:build linux

package linux

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLandlockABIMaskFallback(t *testing.T) {
	h1, ro1, rw1, sz1 := landlockHandledAccessFS(1)
	if sz1 != 8 || h1 != rw1 || (rw1&landlockAccessFSRefer) != 0 || (rw1&landlockAccessFSTruncate) != 0 {
		t.Fatalf("ABI v1 unexpected: h=%#x ro=%#x rw=%#x sz=%d", h1, ro1, rw1, sz1)
	}

	_, _, rw2, sz2 := landlockHandledAccessFS(2)
	if sz2 != 8 || (rw2&landlockAccessFSRefer) == 0 || (rw2&landlockAccessFSTruncate) != 0 {
		t.Fatalf("ABI v2 unexpected: rw=%#x sz=%d", rw2, sz2)
	}

	_, _, rw3, sz3 := landlockHandledAccessFS(3)
	if sz3 != 8 || (rw3&landlockAccessFSTruncate) == 0 {
		t.Fatalf("ABI v3 unexpected: rw=%#x sz=%d", rw3, sz3)
	}

	_, _, rw4, sz4 := landlockHandledAccessFS(4)
	if sz4 != 16 || (rw4&landlockAccessFSTruncate) == 0 {
		t.Fatalf("ABI v4 unexpected: rw=%#x sz=%d", rw4, sz4)
	}
}

func TestLandlockEnforceBlocksOutsideWrites(t *testing.T) {
	if _, err := DetectLandlockABI(); err != nil {
		t.Skipf("Landlock unavailable on host: %v", err)
	}

	if os.Getenv("GBRL_LANDLOCK_SUBPROCESS") == "1" {
		ws := os.Getenv("GBRL_TEST_WS")
		outside := os.Getenv("GBRL_TEST_OUTSIDE")

		if err := ApplyLandlock(LandlockConfig{
			Workspace: ws,
			Enforce:   true,
		}); err != nil {
			t.Fatalf("ApplyLandlock: %v", err)
		}

		// Writing inside workspace must succeed.
		if err := os.WriteFile(filepath.Join(ws, "ok.txt"), []byte("ok"), 0o600); err != nil {
			t.Fatalf("write inside workspace failed: %v", err)
		}

		// Writing outside workspace (and outside /tmp) must fail with EACCES.
		err := os.WriteFile(filepath.Join(outside, "blocked.txt"), []byte("no"), 0o600)
		if err == nil {
			t.Fatal("expected EACCES writing outside workspace, got nil")
		}
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("expected EACCES, got %v", err)
		}
		return
	}

	ws := t.TempDir()
	outside, err := os.MkdirTemp(".", "landlock-outside-*")
	if err != nil {
		t.Fatalf("MkdirTemp outside: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outside) })
	absOutside, err := filepath.Abs(outside)
	if err != nil {
		t.Fatalf("Abs outside: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestLandlockEnforceBlocksOutsideWrites$")
	cmd.Env = append(os.Environ(),
		"GBRL_LANDLOCK_SUBPROCESS=1",
		"GBRL_TEST_WS="+ws,
		"GBRL_TEST_OUTSIDE="+absOutside,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, string(out))
	}
}

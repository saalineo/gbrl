//go:build linux

package linux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunPreflight(t *testing.T) {
	rep := RunPreflight()
	if rep.KernelVersion == "" {
		t.Fatal("expected non-empty KernelVersion")
	}
	if len(rep.Checks) < 5 {
		t.Fatalf("expected at least 5 preflight checks, got %d", len(rep.Checks))
	}
}

func TestInspectBwrapPath_NonSetuidAndSetuid(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bwrap")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := inspectBwrapPath(bin)
	if res.Status != CheckPass {
		t.Fatalf("non-setuid bwrap status = %s, want PASS (%s)", res.Status, res.Detail)
	}

	if err := os.Chmod(bin, 0o755|os.ModeSetuid); err != nil {
		t.Skipf("chmod setuid not permitted: %v", err)
	}
	info, err := os.Stat(bin)
	if err != nil || info.Mode()&os.ModeSetuid == 0 {
		t.Skip("filesystem ignored setuid bit")
	}
	resSetuid := inspectBwrapPath(bin)
	if resSetuid.Status != CheckFail {
		t.Fatalf("setuid bwrap status = %s, want FAIL", resSetuid.Status)
	}
}

func TestCheckPtraceAndAppArmorHelpers(t *testing.T) {
	dir := t.TempDir()
	yama := filepath.Join(dir, "ptrace_scope")
	if err := os.WriteFile(yama, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := checkPtraceScope(yama); c.Status != CheckPass {
		t.Fatalf("ptrace_scope=1 status = %s, want PASS", c.Status)
	}
	if err := os.WriteFile(yama, []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := checkPtraceScope(yama); c.Status != CheckWarn {
		t.Fatalf("ptrace_scope=2 status = %s, want WARN", c.Status)
	}

	aa := filepath.Join(dir, "aa_userns")
	if err := os.WriteFile(aa, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := checkAppArmorUserns(aa); c.Status != CheckWarn {
		t.Fatalf("apparmor_userns=1 status = %s, want WARN", c.Status)
	}
}

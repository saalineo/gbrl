//go:build linux && amd64

package linux_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/capture/ptrace"
	containlinux "github.com/local/gbrl/internal/contain/linux"
	"github.com/local/gbrl/internal/interceptor"
	"golang.org/x/sys/unix"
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

func skipIfBwrapUnsupported(t *testing.T, err error, out string) {
	t.Helper()
	combined := ""
	if err != nil {
		combined += err.Error() + " "
	}
	combined += out
	if strings.Contains(combined, "Function not implemented") ||
		strings.Contains(combined, "Operation not permitted") ||
		strings.Contains(combined, "setting up uid map") {
		t.Skipf("bwrap userns blocked by outer host/sandbox: %s", strings.TrimSpace(combined))
	}
}

func TestContain_UringProbeBlockedAndLogged(t *testing.T) {
	// 1. Verify standalone InstallBlockSeccomp blocks io_uring_setup with ENOSYS
	//    and ptrace with EPERM in a static binary.
	binDir := t.TempDir()
	uringBin := filepath.Join(binDir, "uring_probe")
	cmd := exec.Command("go", "build", "-o", uringBin, "../../../testdata/fixtures/uring_probe")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build static uring_probe: %v\n%s", err, string(out))
	}

	if os.Getenv("GBRL_BLOCK_SECCOMP_SUB") == "1" {
		if err := containlinux.InstallBlockSeccomp(); err != nil {
			t.Fatalf("InstallBlockSeccomp: %v", err)
		}
		out, err := exec.Command(os.Getenv("GBRL_URING_BIN")).CombinedOutput()
		if err != nil {
			t.Fatalf("run uring_probe: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "status=blocked errno=38") {
			t.Fatalf("expected ENOSYS (errno=38), got: %s", string(out))
		}
		// Also verify ptrace(PTRACE_TRACEME) is blocked with EPERM.
		_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_TRACEME, 0, 0, 0, 0, 0)
		if errno != unix.EPERM {
			t.Fatalf("expected EPERM from ptrace, got %v", errno)
		}
		return
	}

	sub := exec.Command(os.Args[0], "-test.run=^TestContain_UringProbeBlockedAndLogged$")
	sub.Env = append(os.Environ(),
		"GBRL_BLOCK_SECCOMP_SUB=1",
		"GBRL_URING_BIN="+uringBin,
	)
	if out, err := sub.CombinedOutput(); err != nil {
		t.Fatalf("seccomp block subprocess failed: %v\n%s", err, string(out))
	}

	// 2. Verify ptrace + seccomp-trace logs io_uring_setup with DecisionDeny.
	watchBin := filepath.Join(binDir, "gbrl-watch")
	if out, err := exec.Command("go", "build", "-o", watchBin, "../../../cmd/gbrl-watch").CombinedOutput(); err != nil {
		t.Fatalf("build gbrl-watch: %v\n%s", err, string(out))
	}

	var stdout bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tr := ptrace.New()
	sess, err := tr.Start(ctx, capture.LaunchSpec{
		Command:      watchBin,
		Args:         []string{"__init", "--", uringBin},
		Env:          os.Environ(),
		Profile:      "balanced",
		BlockEvasion: true,
		Stdout:       &stdout,
		Stderr:       &stdout,
	})
	if err != nil {
		t.Fatalf("ptrace Start: %v", err)
	}

	var events []interceptor.CallRecord
	for ev := range sess.Events() {
		events = append(events, ev)
	}
	if err := sess.Stop(ctx); err != nil {
		t.Fatalf("ptrace Stop: %v", err)
	}

	var sawDeniedUring bool
	for _, ev := range events {
		if ev.Type == "io_uring_setup" && ev.Decision == interceptor.DecisionDeny && ev.Errno == int32(unix.ENOSYS) {
			sawDeniedUring = true
		}
	}
	if !sawDeniedUring {
		if hasOuterSeccomp() {
			t.Skip("outer seccomp filter (Seccomp: 2) intercepts io_uring_setup before inner SECCOMP_RET_TRACE")
		}
		t.Fatalf("expected denied io_uring_setup event with ENOSYS; stdout=%q events=%+v", stdout.String(), events)
	}
}

func TestContain_SymlinkAndTraversalBlockedByLandlock(t *testing.T) {
	if _, err := containlinux.DetectLandlockABI(); err != nil {
		t.Skipf("Landlock unavailable: %v", err)
	}

	if os.Getenv("GBRL_LANDLOCK_ESCAPE_SUB") == "1" {
		ws := os.Getenv("GBRL_TEST_WS")
		outside := os.Getenv("GBRL_TEST_OUTSIDE")

		if err := containlinux.ApplyLandlock(containlinux.LandlockConfig{
			Workspace: ws,
			Enforce:   true,
		}); err != nil {
			t.Fatalf("ApplyLandlock: %v", err)
		}

		// Symlink inside workspace pointing outside must be blocked with EACCES.
		linkPath := filepath.Join(ws, "escape_link")
		err := os.WriteFile(linkPath, []byte("pwned"), 0o600)
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("symlink write expected EACCES, got %v", err)
		}

		// Relative path traversal outside workspace must be blocked with EACCES.
		travPath := filepath.Join(ws, "..", filepath.Base(outside), "trav.txt")
		err = os.WriteFile(travPath, []byte("pwned"), 0o600)
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("traversal write expected EACCES, got %v", err)
		}
		return
	}

	parentDir, err := os.MkdirTemp(".", "contain-ll-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parentDir) })
	absParent, err := filepath.Abs(parentDir)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}

	ws := filepath.Join(absParent, "ws")
	outside := filepath.Join(absParent, "outside")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.txt"), filepath.Join(ws, "escape_link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	sub := exec.Command(os.Args[0], "-test.run=^TestContain_SymlinkAndTraversalBlockedByLandlock$")
	sub.Env = append(os.Environ(),
		"GBRL_LANDLOCK_ESCAPE_SUB=1",
		"GBRL_TEST_WS="+ws,
		"GBRL_TEST_OUTSIDE="+outside,
	)
	if out, err := sub.CombinedOutput(); err != nil {
		t.Fatalf("landlock escape subprocess failed: %v\n%s", err, string(out))
	}
}

func TestContain_SupervisorKillsProcessTree(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tr := ptrace.New()
	sess, err := tr.Start(ctx, capture.LaunchSpec{
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 30 & wait"},
		Env:     os.Environ(),
	})
	if err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}

	time.Sleep(100 * time.Millisecond)
	cancel()

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopCancel()
	if err := sess.Stop(stopCtx); err != nil {
		t.Fatalf("Stop failed to kill process tree promptly: %v", err)
	}
}

func TestContain_BwrapProfiles_FixturesAndDevTools(t *testing.T) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not installed")
	}

	binDir := t.TempDir()
	idReaderBin := filepath.Join(binDir, "id_reader")
	secretProberBin := filepath.Join(binDir, "secret_prober")
	for name, outBin := range map[string]string{
		"id_reader":     idReaderBin,
		"secret_prober": secretProberBin,
	} {
		if out, err := exec.Command("go", "build", "-o", outBin, "../../../testdata/fixtures/"+name).CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, string(out))
		}
	}

	decoyBase := t.TempDir()
	for _, prof := range []string{"balanced", "strict"} {
		t.Run(prof, func(t *testing.T) {
			layout, err := containlinux.PrepareSandboxLayout(prof, decoyBase, nil)
			if err != nil {
				t.Fatalf("PrepareSandboxLayout: %v", err)
			}
			defer layout.Cleanup()

			ws := t.TempDir()

			// 1. id_reader must see decoy machine-id and must not see /sys/class/dmi/id.
			args, err := containlinux.BuildBwrapArgs(containlinux.BwrapConfig{
				Profile:   prof,
				Workspace: ws,
				Layout:    layout,
				TargetExe: idReaderBin,
			}, []string{"/bin/sh", "-c", idReaderBin + " && cat /etc/machine-id"})
			if err != nil {
				t.Fatalf("BuildBwrapArgs(id_reader): %v", err)
			}
			out, err := exec.Command(bwrapPath, args...).CombinedOutput()
			skipIfBwrapUnsupported(t, err, string(out))
			if err != nil {
				t.Fatalf("bwrap id_reader failed: %v\n%s", err, string(out))
			}
			if !strings.Contains(string(out), layout.Identity.MachineID) {
				t.Errorf("expected decoy machine-id %q, got:\n%s", layout.Identity.MachineID, string(out))
			}
			if !strings.Contains(string(out), "readable=2") {
				t.Errorf("expected only machine-id and boot_id readable (readable=2), got:\n%s", string(out))
			}

			// 2. secret_prober must not see real ~/.ssh or ~/.aws.
			sArgs, err := containlinux.BuildBwrapArgs(containlinux.BwrapConfig{
				Profile:   prof,
				Workspace: ws,
				Layout:    layout,
				TargetExe: secretProberBin,
			}, []string{secretProberBin})
			if err != nil {
				t.Fatalf("BuildBwrapArgs(secret_prober): %v", err)
			}
			sOut, err := exec.Command(bwrapPath, sArgs...).CombinedOutput()
			skipIfBwrapUnsupported(t, err, string(sOut))
			if err != nil {
				t.Fatalf("bwrap secret_prober failed: %v\n%s", err, string(sOut))
			}
			if !strings.Contains(string(sOut), "status=blocked_or_missing") {
				t.Errorf("expected secret_prober blocked_or_missing, got:\n%s", string(sOut))
			}
		})
	}

	// 3. git and go test succeed in balanced mode.
	t.Run("balanced_git_and_go_test", func(t *testing.T) {
		layout, err := containlinux.PrepareSandboxLayout("balanced", decoyBase, nil)
		if err != nil {
			t.Fatalf("PrepareSandboxLayout: %v", err)
		}
		defer layout.Cleanup()

		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/demo\n\ngo 1.22\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, "demo_test.go"), []byte("package demo\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		args, err := containlinux.BuildBwrapArgs(containlinux.BwrapConfig{
			Profile:   "balanced",
			Workspace: ws,
			Layout:    layout,
			AllowedEnv: map[string]string{
				"GOCACHE": "/tmp/gocache",
			},
		}, []string{"/bin/sh", "-c", "git init -q && git status -s && go test ./..."})
		if err != nil {
			t.Fatalf("BuildBwrapArgs: %v", err)
		}
		out, err := exec.Command(bwrapPath, args...).CombinedOutput()
		skipIfBwrapUnsupported(t, err, string(out))
		if err != nil {
			t.Fatalf("balanced git/go test failed: %v\n%s", err, string(out))
		}
	})
}

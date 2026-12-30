//go:build linux && amd64

package ptrace

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"golang.org/x/sys/unix"
)

func makeStopStatus(sig unix.Signal, trapCause int) unix.WaitStatus {
	// WaitStatus layout on Linux: (trapCause << 16) | (sig << 8) | 0x7f
	return unix.WaitStatus((trapCause << 16) | (int(sig) << 8) | 0x7f)
}

func TestTracer_PreflightHost(t *testing.T) {
	tr := New()
	caps, err := tr.Preflight(context.Background())
	if err != nil {
		t.Fatalf("Preflight() error = %v", err)
	}
	if len(caps) == 0 {
		t.Fatal("Preflight() returned empty capabilities")
	}
	for _, domain := range []string{"fs", "net", "proc"} {
		lvl := caps.Level(domain)
		if lvl != capture.SignalFull && lvl != capture.SignalPartial {
			t.Fatalf("caps.Level(%q) = %q, want full or partial", domain, lvl)
		}
	}
}

func TestTracer_PreflightYamaScopes(t *testing.T) {
	tmpDir := t.TempDir()
	statusPath := filepath.Join(tmpDir, "status")
	if err := os.WriteFile(statusPath, []byte("Name:\ttest\nSeccomp:\t2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		scopeBody string
		wantErr   bool
	}{
		{name: "scope 0 allowed", scopeBody: "0\n", wantErr: false},
		{name: "scope 1 allowed", scopeBody: "1\n", wantErr: false},
		{name: "scope 3 prohibited", scopeBody: "3\n", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			yamaPath := filepath.Join(tmpDir, "ptrace_scope")
			if err := os.WriteFile(yamaPath, []byte(tc.scopeBody), 0o600); err != nil {
				t.Fatal(err)
			}
			tr := &Tracer{
				yamaScopePath: yamaPath,
				statusPath:    statusPath,
			}
			_, err := tr.Preflight(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("Preflight() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestHandleStoppedThread_UnknownTIDBeforeFork(t *testing.T) {
	s := &Session{events: make(chan interceptor.CallRecord, 8)}
	threads := map[int]*threadState{
		100: {tid: 100, tgid: 100, ppid: 1, inited: true},
	}

	// Child TID 101 delivers SIGSTOP before parent's PTRACE_EVENT_CLONE arrives.
	if sig, step := s.handleStoppedThread(threads, 101, makeStopStatus(unix.SIGSTOP, 0)); sig != 0 || step {
		t.Fatalf("initial child SIGSTOP = (%d, %v), want (0, false)", sig, step)
	}
	if !threads[101].inited {
		t.Fatal("expected unknown child TID 101 to be marked inited")
	}

	// Now parent's CLONE event arrives and updates child's TGID/PPID.
	registerChildThread(threads, threads[100], 101, true)
	if threads[101].tgid != 100 || threads[101].ppid != 1 {
		t.Fatalf("clone child state = %+v, want tgid=100 ppid=1", threads[101])
	}

	// Forked child TID 102 gets its own TGID and parent's TGID as PPID.
	registerChildThread(threads, threads[100], 102, false)
	if threads[102].tgid != 102 || threads[102].ppid != 100 {
		t.Fatalf("fork child state = %+v, want tgid=102 ppid=100", threads[102])
	}
}

func TestHandleStoppedThread_MigrateExecThread(t *testing.T) {
	pending := &interceptor.CallRecord{Type: "execve", TID: 201}
	threads := map[int]*threadState{
		200: {tid: 200, tgid: 200, ppid: 1, inited: true},
		201: {tid: 201, tgid: 200, ppid: 1, inited: true, awaitingExit: true, pendingSyscall: pending},
	}

	migrateExecThread(threads, 200, 201)

	if _, exists := threads[201]; exists {
		t.Fatal("expected old TID 201 to be removed after exec migration")
	}
	st := threads[200]
	if st == nil || st.tid != 200 || st.tgid != 200 || !st.awaitingExit || st.pendingSyscall != pending {
		t.Fatalf("migrated thread state = %+v, want tid=200 tgid=200 awaitingExit=true with preserved pendingSyscall", st)
	}
}

func TestHandleStoppedThread_SignalForwarding(t *testing.T) {
	s := &Session{events: make(chan interceptor.CallRecord, 8)}
	threads := map[int]*threadState{
		300: {tid: 300, tgid: 300, ppid: 1, inited: true},
	}

	// Real signals (SIGINT, SIGTERM, post-init SIGSTOP) must be forwarded.
	for _, wantSig := range []unix.Signal{unix.SIGINT, unix.SIGTERM, unix.SIGSTOP} {
		if got, _ := s.handleStoppedThread(threads, 300, makeStopStatus(wantSig, 0)); got != int(wantSig) {
			t.Fatalf("real signal %v forwarded = %d, want %d", wantSig, got, int(wantSig))
		}
	}
}

func buildWatchAndFixture(t *testing.T, fixture string) (string, string) {
	t.Helper()
	binDir := t.TempDir()
	watchBin := filepath.Join(binDir, "gbrl-watch")
	fixBin := filepath.Join(binDir, fixture)

	buildWatch := exec.Command("go", "build", "-o", watchBin, "../../../cmd/gbrl-watch")
	if out, err := buildWatch.CombinedOutput(); err != nil {
		t.Fatalf("build gbrl-watch: %v\n%s", err, out)
	}

	fixPkg := filepath.Join("..", "..", "..", "testdata", "fixtures", fixture)
	buildFix := exec.Command("go", "build", "-o", fixBin, fixPkg)
	if out, err := buildFix.CombinedOutput(); err != nil {
		t.Fatalf("build fixture %q: %v\n%s", fixture, err, out)
	}
	return watchBin, fixBin
}

func TestTracer_SeccompFixtures_ForkTreeAndThreadExec(t *testing.T) {
	for _, fixture := range []string{"fork_tree", "thread_exec"} {
		t.Run(fixture, func(t *testing.T) {
			watchBin, fixBin := buildWatchAndFixture(t, fixture)

			tr := New()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			sess, err := tr.Start(ctx, capture.LaunchSpec{
				Command: watchBin,
				Args:    []string{"__init", fixBin},
			})
			if err != nil {
				t.Fatalf("Start() error = %v", err)
			}

			var events []interceptor.CallRecord
			for ev := range sess.Events() {
				events = append(events, ev)
			}
			if err := sess.Stop(ctx); err != nil {
				t.Fatalf("Stop() error = %v", err)
			}

			if len(events) == 0 {
				t.Fatalf("%s: expected captured seccomp events, got 0", fixture)
			}

			var execCount int
			pids := make(map[int32]bool)
			for _, ev := range events {
				pids[ev.PID] = true
				if ev.Type == "execve" {
					execCount++
				}
			}

			if execCount < 2 {
				t.Fatalf("%s: execCount = %d, want >= 2 (parent + child)", fixture, execCount)
			}
			if len(pids) < 2 {
				t.Fatalf("%s: expected events from >= 2 PIDs, got %d (%v)", fixture, len(pids), pids)
			}
		})
	}
}

func TestTracer_SeccompOpenAndErrno(t *testing.T) {
	watchBin, _ := buildWatchAndFixture(t, "id_reader")

	tr := New()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := tr.Start(ctx, capture.LaunchSpec{
		Command: watchBin,
		Args:    []string{"__init", "/bin/sh", "-c", "cat /etc/hosts /nonexistent_gbrl_probe >/dev/null 2>&1 || true"},
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	var seenOpen, seenHosts, seenENOENT bool
	for ev := range sess.Events() {
		if ev.Type == "openat" || ev.Type == "open" || ev.Type == "openat2" {
			seenOpen = true
			if ev.Path == "/etc/hosts" && ev.Result >= 0 {
				seenHosts = true
			}
			if ev.Path == "/nonexistent_gbrl_probe" && ev.Errno == int32(unix.ENOENT) {
				seenENOENT = true
			}
		}
	}
	if err := sess.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}

	if !seenOpen {
		if seccompActive, _ := checkSeccompSupport(defaultStatusPath); seccompActive {
			t.Skip("outer seccomp filter (Seccomp: 2) intercepts openat before inner SECCOMP_RET_TRACE")
		}
	}
	if !seenHosts {
		t.Fatal("expected openat(/etc/hosts) with Result >= 0")
	}
	if !seenENOENT {
		t.Fatal("expected openat(/nonexistent_gbrl_probe) with Errno == ENOENT")
	}
}

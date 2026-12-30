//go:build linux

package ptrace

import (
	"context"
	"os"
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
	threads := map[int]*threadState{
		100: {tid: 100, tgid: 100, ppid: 1, inited: true},
	}

	// Child TID 101 delivers SIGSTOP before parent's PTRACE_EVENT_CLONE arrives.
	if sig := handleStoppedThread(threads, 101, makeStopStatus(unix.SIGSTOP, 0)); sig != 0 {
		t.Fatalf("initial child SIGSTOP forwarded sig = %d, want 0", sig)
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

func TestHandleStoppedThread_SignalForwardingAndSyscallToggle(t *testing.T) {
	threads := map[int]*threadState{
		300: {tid: 300, tgid: 300, ppid: 1, inited: true},
	}

	// Syscall enter (SIGTRAP|0x80)
	if sig := handleStoppedThread(threads, 300, makeStopStatus(unix.SIGTRAP|0x80, 0)); sig != 0 {
		t.Fatalf("syscall enter forwarded sig = %d, want 0", sig)
	}
	if !threads[300].awaitingExit || threads[300].pendingSyscall == nil {
		t.Fatalf("expected awaitingExit=true and pendingSyscall set, got %+v", threads[300])
	}

	// Syscall exit (SIGTRAP|0x80)
	if sig := handleStoppedThread(threads, 300, makeStopStatus(unix.SIGTRAP|0x80, 0)); sig != 0 {
		t.Fatalf("syscall exit forwarded sig = %d, want 0", sig)
	}
	if threads[300].awaitingExit || threads[300].pendingSyscall != nil {
		t.Fatalf("expected awaitingExit=false and pendingSyscall cleared, got %+v", threads[300])
	}

	// Real signals (SIGINT, SIGTERM, post-init SIGSTOP) must be forwarded.
	for _, wantSig := range []unix.Signal{unix.SIGINT, unix.SIGTERM, unix.SIGSTOP} {
		if got := handleStoppedThread(threads, 300, makeStopStatus(wantSig, 0)); got != int(wantSig) {
			t.Fatalf("real signal %v forwarded = %d, want %d", wantSig, got, int(wantSig))
		}
	}
}

func TestTracer_StartMultiProcessForkExec(t *testing.T) {
	tr := New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := tr.Start(ctx, capture.LaunchSpec{
		Command: "/bin/sh",
		Args:    []string{"-c", "true && /bin/true"},
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	for range sess.Events() {
	}

	if err := sess.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
}

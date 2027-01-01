//go:build linux

package monitor

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/telemetry"
)

func TestParseSockaddr(t *testing.T) {
	// AF_INET: 192.168.1.10:8443
	v4 := make([]byte, 16)
	binary.LittleEndian.PutUint16(v4[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(v4[2:4], 8443)
	copy(v4[4:8], net.ParseIP("192.168.1.10").To4())

	addr, port := ParseSockaddr(v4)
	if addr != "192.168.1.10" || port != 8443 {
		t.Fatalf("AF_INET = (%q, %d), want (192.168.1.10, 8443)", addr, port)
	}

	// AF_INET6: ::1:443
	v6 := make([]byte, 28)
	binary.LittleEndian.PutUint16(v6[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(v6[2:4], 443)
	copy(v6[8:24], net.ParseIP("::1").To16())

	addr, port = ParseSockaddr(v6)
	if addr != "::1" || port != 443 {
		t.Fatalf("AF_INET6 = (%q, %d), want (::1, 443)", addr, port)
	}

	// AF_UNIX: /tmp/gbrl.sock
	un := make([]byte, 32)
	binary.LittleEndian.PutUint16(un[0:2], unix.AF_UNIX)
	copy(un[2:], "/tmp/gbrl.sock")

	addr, port = ParseSockaddr(un)
	if addr != "/tmp/gbrl.sock" || port != 0 {
		t.Fatalf("AF_UNIX = (%q, %d), want (/tmp/gbrl.sock, 0)", addr, port)
	}

	// Short buffer
	if a, p := ParseSockaddr([]byte{1}); a != "" || p != 0 {
		t.Fatalf("short buffer = (%q, %d), want empty", a, p)
	}
}

func TestHandleEntry_NormalizedCallRecords(t *testing.T) {
	col := telemetry.NewRecordingCollector(16)
	pol, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		Pol:       pol,
		Collector: col,
		DryRun:    true,
	}

	cases := []struct {
		regs     syscall.PtraceRegs
		wantType string
		wantCat  interceptor.EventCategory
		wantSize int
		wantClk  uint32
	}{
		{
			regs:     syscall.PtraceRegs{Orig_rax: 41}, // SYS_SOCKET
			wantType: "socket",
			wantCat:  interceptor.CategoryNetwork,
		},
		{
			regs:     syscall.PtraceRegs{Orig_rax: 56}, // SYS_CLONE
			wantType: "clone",
			wantCat:  interceptor.CategoryProcess,
		},
		{
			regs:     syscall.PtraceRegs{Orig_rax: 318, Rsi: 64}, // SYS_GETRANDOM
			wantType: "random_get",
			wantCat:  interceptor.CategoryEntropyCrypto,
			wantSize: 64,
		},
		{
			regs:     syscall.PtraceRegs{Orig_rax: 228, Rdi: 1}, // SYS_CLOCK_GETTIME
			wantType: "clock_time_get",
			wantCat:  interceptor.CategoryTiming,
			wantClk:  1,
		},
	}

	for _, tc := range cases {
		cfg.handleEntry(1234, &tc.regs)
	}

	events := col.Events()
	if len(events) != len(cases) {
		t.Fatalf("got %d events, want %d", len(events), len(cases))
	}
	for i, tc := range cases {
		ev := events[i]
		if ev.Engine != interceptor.EnginePtrace {
			t.Errorf("event[%d].Engine = %q, want ptrace", i, ev.Engine)
		}
		if ev.PID != 1234 || !ev.DryRun {
			t.Errorf("event[%d] pid/dryrun = %d/%v, want 1234/true", i, ev.PID, ev.DryRun)
		}
		if ev.Type != tc.wantType || ev.Category != tc.wantCat {
			t.Errorf("event[%d] type/cat = %q/%q, want %q/%q", i, ev.Type, ev.Category, tc.wantType, tc.wantCat)
		}
		if ev.DataSize != tc.wantSize || ev.ClockID != tc.wantClk {
			t.Errorf("event[%d] size/clk = %d/%d, want %d/%d", i, ev.DataSize, ev.ClockID, tc.wantSize, tc.wantClk)
		}
	}
}

func TestHandleEntry_BlockedSyscallRecorded(t *testing.T) {
	yamlCfg := "block_syscalls:\n  - SYS_SOCKET\n"
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}

	col := telemetry.NewRecordingCollector(8)
	cfg := &Config{
		Pol:       pol,
		Collector: col,
		DryRun:    true,
	}

	action := cfg.handleEntry(4321, &syscall.PtraceRegs{Orig_rax: 41}) // SYS_SOCKET
	if action != policy.ActionKill {
		t.Fatalf("handleEntry action = %v, want ActionKill", action)
	}

	events := col.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].Decision != interceptor.DecisionKill || events[0].Category != interceptor.CategoryNetwork {
		t.Errorf("event[0] = %+v, want Kill + network", events[0])
	}
}

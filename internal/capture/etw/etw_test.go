package etw

import (
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestProcessTracker_TreeAndPIDReuse(t *testing.T) {
	pt := NewProcessTracker(100, 1001)
	if !pt.IsTracked(100) {
		t.Fatal("root PID 100 should be tracked")
	}

	// Child 200 spawned by 100.
	if !pt.OnProcessStart(200, 100, 2001) {
		t.Fatal("child 200 should be tracked")
	}
	// Grandchild 300 spawned by 200.
	if !pt.OnProcessStart(300, 200, 3001) {
		t.Fatal("grandchild 300 should be tracked")
	}
	// Unrelated PID 999 spawned by 888 must be ignored.
	if pt.OnProcessStart(999, 888, 9991) {
		t.Fatal("unrelated PID 999 should not be tracked")
	}

	// Stale stop with wrong ProcessStartKey must NOT remove reused PID 200.
	if pt.OnProcessStop(200, 9999) {
		t.Fatal("stale stop with mismatched ProcessStartKey should be ignored")
	}
	if !pt.IsTracked(200) {
		t.Fatal("PID 200 should remain tracked after stale stop")
	}

	if !pt.OnProcessStop(200, 2001) {
		t.Fatal("matching stop should remove PID 200")
	}
	if pt.IsTracked(200) {
		t.Fatal("PID 200 should no longer be tracked")
	}
}

func TestDecodeRawEvent_ProcessFileRegistryNetwork(t *testing.T) {
	pt := NewProcessTracker(100, 1)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Child process start.
	rec, ok := DecodeRawEvent(RawEvent{
		ProviderGUID:    ProviderKernelProcess,
		EventID:         EventProcessStart,
		PID:             200,
		PPID:            100,
		ProcessStartKey: 2,
		Timestamp:       t0,
		Path:            `C:\Windows\System32\cmd.exe`,
	}, pt)
	if !ok || rec.Engine != interceptor.EngineETW || rec.Type != "execve" {
		t.Fatalf("unexpected process start decode: ok=%v rec=%+v", ok, rec)
	}

	// Registry read from child 200.
	regRec, ok := DecodeRawEvent(RawEvent{
		ProviderGUID: ProviderKernelRegistry,
		EventID:      EventRegQueryValue,
		PID:          200,
		Timestamp:    t0,
		Path:         `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`,
	}, pt)
	if !ok || regRec.Type != "openat" || regRec.Path == "" {
		t.Fatalf("unexpected registry decode: ok=%v rec=%+v", ok, regRec)
	}

	// Network connect from child 200.
	netRec, ok := DecodeRawEvent(RawEvent{
		ProviderGUID: ProviderKernelNetwork,
		EventID:      EventNetTcpConnect,
		PID:          200,
		Timestamp:    t0,
		Addr:         "93.184.216.34",
		Port:         443,
	}, pt)
	if !ok || netRec.Type != "connect" || netRec.Port != 443 {
		t.Fatalf("unexpected network decode: ok=%v rec=%+v", ok, netRec)
	}

	// Untracked PID 555 must be filtered out.
	if _, ok := DecodeRawEvent(RawEvent{
		ProviderGUID: ProviderKernelFile,
		EventID:      EventFileCreate,
		PID:          555,
		Path:         `C:\secret.txt`,
	}, pt); ok {
		t.Fatal("untracked PID 555 should be filtered out")
	}
}

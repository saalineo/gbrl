package interceptor_test

import (
	"crypto/rand"
	"testing"

	"github.com/local/gbrl/internal/interceptor"
)

type sliceRecorder struct {
	records []interceptor.CallRecord
}

func (s *sliceRecorder) Record(rec interceptor.CallRecord) {
	s.records = append(s.records, rec)
}

type denyAll struct{}

func (denyAll) OnOpenFile(string, int32, uint16) interceptor.PolicyDecision {
	return interceptor.DecisionDeny
}
func (denyAll) OnWriteBuffer(int32, []byte) interceptor.PolicyDecision {
	return interceptor.DecisionFreeze
}
func (denyAll) OnNetworkConnect(string, uint16) interceptor.PolicyDecision {
	return interceptor.DecisionDeny
}
func (denyAll) OnExecve(string, []string) interceptor.PolicyDecision {
	return interceptor.DecisionKill
}
func (denyAll) OnRandomGet([]byte) interceptor.PolicyDecision {
	return interceptor.DecisionDeny
}
func (denyAll) OnClockGet(uint32) interceptor.PolicyDecision {
	return interceptor.DecisionDeny
}

func TestNormalizeEventNameAndCategory(t *testing.T) {
	cases := []struct {
		raw         string
		highEntropy bool
		wantName    string
		wantCat     interceptor.EventCategory
	}{
		{"SYS_OPEN", false, "open", interceptor.CategoryFilesystem},
		{"SYS_OPENAT", false, "openat", interceptor.CategoryFilesystem},
		{"path_open", false, "openat", interceptor.CategoryFilesystem},
		{"SYS_WRITE", false, "write", interceptor.CategoryFilesystem},
		{"fd_write", true, "write", interceptor.CategoryEntropyCrypto},
		{"SYS_SOCKET", false, "socket", interceptor.CategoryNetwork},
		{"SYS_CONNECT", false, "connect", interceptor.CategoryNetwork},
		{"sock_connect", false, "connect", interceptor.CategoryNetwork},
		{"SYS_SENDTO", false, "sendto", interceptor.CategoryNetwork},
		{"SYS_EXECVE", false, "execve", interceptor.CategoryProcess},
		{"proc_spawn", false, "execve", interceptor.CategoryProcess},
		{"SYS_CLONE", false, "clone", interceptor.CategoryProcess},
		{"SYS_GETRANDOM", false, "random_get", interceptor.CategoryEntropyCrypto},
		{"random_get", false, "random_get", interceptor.CategoryEntropyCrypto},
		{"SYS_CLOCK_GETTIME", false, "clock_time_get", interceptor.CategoryTiming},
		{"clock_time_get", false, "clock_time_get", interceptor.CategoryTiming},
	}

	for _, tc := range cases {
		if got := interceptor.NormalizeEventName(tc.raw); got != tc.wantName {
			t.Errorf("NormalizeEventName(%q) = %q, want %q", tc.raw, got, tc.wantName)
		}
		if got := interceptor.NormalizeCategory(tc.raw, tc.highEntropy); got != tc.wantCat {
			t.Errorf("NormalizeCategory(%q, %v) = %q, want %q", tc.raw, tc.highEntropy, got, tc.wantCat)
		}
	}
}

func TestRecordingInterceptor_DryRunAndCategories(t *testing.T) {
	rec := &sliceRecorder{}
	ri := &interceptor.RecordingInterceptor{
		Inner:    denyAll{},
		Recorder: rec,
		Engine:   interceptor.EngineWASM,
		PID:      42,
		DryRun:   true,
	}

	// DryRun must return DecisionAllow for all calls, while recording Inner's decision.
	if d := ri.OnOpenFile("/etc/passwd", 3, 0); d != interceptor.DecisionAllow {
		t.Fatalf("OnOpenFile DryRun = %v, want Allow", d)
	}
	if d := ri.OnWriteBuffer(1, []byte("hello")); d != interceptor.DecisionAllow {
		t.Fatalf("OnWriteBuffer DryRun = %v, want Allow", d)
	}
	highEnt := make([]byte, 4096)
	if _, err := rand.Read(highEnt); err != nil {
		t.Fatal(err)
	}
	if d := ri.OnWriteBuffer(4, highEnt); d != interceptor.DecisionAllow {
		t.Fatalf("OnWriteBuffer high-entropy DryRun = %v, want Allow", d)
	}
	if d := ri.OnNetworkConnect("10.0.0.1", 443); d != interceptor.DecisionAllow {
		t.Fatalf("OnNetworkConnect DryRun = %v, want Allow", d)
	}
	if d := ri.OnExecve("/bin/sh", []string{"sh", "-c", "id"}); d != interceptor.DecisionAllow {
		t.Fatalf("OnExecve DryRun = %v, want Allow", d)
	}
	if d := ri.OnRandomGet(make([]byte, 32)); d != interceptor.DecisionAllow {
		t.Fatalf("OnRandomGet DryRun = %v, want Allow", d)
	}
	if d := ri.OnClockGet(1); d != interceptor.DecisionAllow {
		t.Fatalf("OnClockGet DryRun = %v, want Allow", d)
	}

	if len(rec.records) != 7 {
		t.Fatalf("got %d records, want 7", len(rec.records))
	}

	wantCats := []interceptor.EventCategory{
		interceptor.CategoryFilesystem,
		interceptor.CategoryFilesystem,
		interceptor.CategoryEntropyCrypto,
		interceptor.CategoryNetwork,
		interceptor.CategoryProcess,
		interceptor.CategoryEntropyCrypto,
		interceptor.CategoryTiming,
	}
	for i, wantCat := range wantCats {
		r := rec.records[i]
		if r.Category != wantCat {
			t.Errorf("record[%d].Category = %q, want %q", i, r.Category, wantCat)
		}
		if !r.DryRun {
			t.Errorf("record[%d].DryRun = false, want true", i)
		}
		if r.Engine != interceptor.EngineWASM || r.PID != 42 {
			t.Errorf("record[%d] engine/pid = %q/%d, want wasm/42", i, r.Engine, r.PID)
		}
		if r.Timestamp.IsZero() {
			t.Errorf("record[%d].Timestamp is zero", i)
		}
	}

	if rec.records[0].Decision != interceptor.DecisionDeny || rec.records[0].Path != "/etc/passwd" {
		t.Errorf("open record mismatch: %+v", rec.records[0])
	}
	if !rec.records[2].HighEntropy || rec.records[2].DataSize != 4096 {
		t.Errorf("high-entropy write record mismatch: %+v", rec.records[2])
	}
	if rec.records[3].Addr != "10.0.0.1" || rec.records[3].Port != 443 {
		t.Errorf("network record mismatch: %+v", rec.records[3])
	}
	if rec.records[4].Decision != interceptor.DecisionKill || len(rec.records[4].Args) != 3 {
		t.Errorf("execve record mismatch: %+v", rec.records[4])
	}
	if rec.records[5].DataSize != 32 {
		t.Errorf("random_get record mismatch: %+v", rec.records[5])
	}
	if rec.records[6].ClockID != 1 {
		t.Errorf("clock_time_get record mismatch: %+v", rec.records[6])
	}
}

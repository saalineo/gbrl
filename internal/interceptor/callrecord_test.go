package interceptor_test

import (
	"crypto/rand"
	"encoding/json"
	"reflect"
	"testing"
	"time"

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

func TestCallRecordV2_NormalizeAndBackwardsCompatibility(t *testing.T) {
	// v1-style struct literal without v2 fields must normalize cleanly.
	v1 := interceptor.CallRecord{
		Engine: interceptor.EnginePtrace,
		PID:    100,
		Type:   "SYS_OPENAT",
		Path:   "/tmp/data.txt",
	}.Normalize()

	if v1.SchemaVersion != interceptor.CallRecordSchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", v1.SchemaVersion, interceptor.CallRecordSchemaVersion)
	}
	if v1.Type != "openat" {
		t.Fatalf("Type = %q, want %q", v1.Type, "openat")
	}
	if v1.Category != interceptor.CategoryFilesystem {
		t.Fatalf("Category = %q, want %q", v1.Category, interceptor.CategoryFilesystem)
	}

	// Explicit SchemaVersion and v2 fields must be preserved.
	start := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	v2 := interceptor.CallRecord{
		SchemaVersion: 2,
		SessionID:     "sess-abc123",
		Seq:           7,
		Timestamp:     start.Add(time.Second),
		StartTime:     start,
		Engine:        interceptor.EngineEBPF,
		Source:        "tracepoint/syscalls/sys_enter_write",
		PID:           200,
		PPID:          1,
		TID:           201,
		Comm:          "worker",
		Exe:           "/usr/local/bin/worker",
		ExeHash:       "sha256:deadbeef",
		ResourceClass: "secret_file",
		Type:          "fd_write",
		HighEntropy:   true,
		Flags:         0x42,
		Result:        512,
		Errno:         0,
		DurationNS:    1500,
		Args:          []string{"worker", "--token=supersecret", "--mode", "fast"},
		Attrs:         map[string]string{"decoy": "true"},
	}.Normalize()

	if v2.SchemaVersion != 2 || v2.SessionID != "sess-abc123" || v2.Seq != 7 {
		t.Fatalf("v2 header metadata lost: %+v", v2)
	}
	if v2.PPID != 1 || v2.TID != 201 || v2.Comm != "worker" || v2.Exe != "/usr/local/bin/worker" || v2.ExeHash != "sha256:deadbeef" {
		t.Fatalf("v2 process metadata lost: %+v", v2)
	}
	if v2.ResourceClass != "secret_file" || v2.Result != 512 || v2.Source == "" || !v2.StartTime.Equal(start) {
		t.Fatalf("v2 resource/result/source metadata lost: %+v", v2)
	}
	if v2.Type != "write" || v2.Category != interceptor.CategoryEntropyCrypto {
		t.Fatalf("v2 Type/Category = %q/%q, want write/entropy_crypto", v2.Type, v2.Category)
	}
	wantRedacted := []string{"worker", "--token=[REDACTED]", "--mode", "fast"}
	if !reflect.DeepEqual(v2.RedactedArgv, wantRedacted) {
		t.Fatalf("RedactedArgv = %v, want %v", v2.RedactedArgv, wantRedacted)
	}
	if v2.Attrs["decoy"] != "true" {
		t.Fatalf("v2 Attrs lost: %+v", v2.Attrs)
	}

	// JSON round-trip serialization must preserve all v1 and v2 fields.
	data, err := json.Marshal(v2)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var decoded interceptor.CallRecord
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if !reflect.DeepEqual(decoded, v2) {
		t.Fatalf("JSON round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, v2)
	}
}

func TestRedactArgs(t *testing.T) {
	if got := interceptor.RedactArgs(nil); got != nil {
		t.Fatalf("RedactArgs(nil) = %v, want nil", got)
	}

	in := []string{
		"/usr/bin/curl",
		"--token", "tok_123",
		"--password=hunter2",
		"API_KEY=secret_val",
		"-H", "Accept: application/json",
	}
	want := []string{
		"/usr/bin/curl",
		"--token", "[REDACTED]",
		"--password=[REDACTED]",
		"API_KEY=[REDACTED]",
		"-H", "Accept: application/json",
	}
	got := interceptor.RedactArgs(in)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RedactArgs() = %v, want %v", got, want)
	}
}

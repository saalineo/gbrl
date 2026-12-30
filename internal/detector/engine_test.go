package detector

import (
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

type stubRule struct {
	id     string
	window time.Duration
	thresh int
}

func (r *stubRule) ID() string            { return r.id }
func (r *stubRule) Window() time.Duration { return r.window }
func (r *stubRule) Evaluate(st *sessionState, rec interceptor.CallRecord, now time.Time) (Finding, bool) {
	w := st.window(r.id, r.window)
	w.Add(rec.Path, now)
	if w.Count(now) >= r.thresh {
		return Finding{
			RuleID:     r.id,
			Severity:   SeveritySuspicious,
			Evidence:   w.Keys(now),
			Confidence: 0.9,
		}, true
	}
	return Finding{}, false
}

func TestEngine_WindowExpiryAndDeduplication(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(nil, &stubRule{
		id:     "test-window",
		window: 10 * time.Second,
		thresh: 2,
	})

	// First event at t0: below threshold.
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "s1",
		Timestamp: t0,
		PID:       100,
		Comm:      "agent",
		Type:      "openat",
		Path:      "/a",
	}); len(got) != 0 {
		t.Fatalf("expected 0 findings at t0, got %+v", got)
	}

	// Second distinct event at t0+2s: reaches threshold -> fires once.
	got := eng.Process(interceptor.CallRecord{
		SessionID: "s1",
		Timestamp: t0.Add(2 * time.Second),
		PID:       100,
		Comm:      "agent",
		Type:      "openat",
		Path:      "/b",
	})
	if len(got) != 1 || got[0].RuleID != "test-window" {
		t.Fatalf("expected 1 finding at t0+2s, got %+v", got)
	}

	// Third distinct event at t0+3s: within 10s dedup window -> suppressed.
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "s1",
		Timestamp: t0.Add(3 * time.Second),
		PID:       100,
		Comm:      "agent",
		Type:      "openat",
		Path:      "/c",
	}); len(got) != 0 {
		t.Fatalf("expected deduplicated 0 findings at t0+3s, got %+v", got)
	}

	// Event at t0+15s: /a and /b expired (>10s ago), only /c (12s old -> expired) and /d -> count=1, no fire.
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "s1",
		Timestamp: t0.Add(15 * time.Second),
		PID:       100,
		Comm:      "agent",
		Type:      "openat",
		Path:      "/d",
	}); len(got) != 0 {
		t.Fatalf("expected 0 findings after window expiry, got %+v", got)
	}

	// Second event in new window at t0+16s -> fires again.
	got = eng.Process(interceptor.CallRecord{
		SessionID: "s1",
		Timestamp: t0.Add(16 * time.Second),
		PID:       100,
		Comm:      "agent",
		Type:      "openat",
		Path:      "/e",
	})
	if len(got) != 1 {
		t.Fatalf("expected 1 finding in new window at t0+16s, got %+v", got)
	}
}

func TestEngine_SessionIsolation(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(nil, &stubRule{
		id:     "test-window",
		window: 10 * time.Second,
		thresh: 2,
	})

	if got := eng.Process(interceptor.CallRecord{SessionID: "s1", Timestamp: t0, Type: "openat", Path: "/a"}); len(got) != 0 {
		t.Fatalf("unexpected finding: %+v", got)
	}
	if got := eng.Process(interceptor.CallRecord{SessionID: "s2", Timestamp: t0.Add(time.Second), Type: "openat", Path: "/b"}); len(got) != 0 {
		t.Fatalf("sessions should be isolated, got %+v", got)
	}
}

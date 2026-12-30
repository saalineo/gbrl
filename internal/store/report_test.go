package store

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/detector"
	"github.com/local/gbrl/internal/interceptor"
)

func TestBuildAndRenderReport(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	rep := SessionReport{
		Session: SessionRecord{
			ID:      "sess-123",
			Command: "agent\x1b[31m-evil\x1b[0m",
			Profile: "observe",
			Capabilities: capture.Capabilities{
				"fs":   capture.SignalFull,
				"net":  capture.SignalBlind,
				"proc": capture.SignalFull,
			},
			Lost:      0,
			StartedAt: t0,
			EndedAt:   t0.Add(2 * time.Second),
		},
		Events: []interceptor.CallRecord{
			{Type: "openat", Path: "/etc/hosts", Decision: interceptor.DecisionAllow},
			{Type: "openat", Path: "/home/user/.ssh/id_rsa", Decision: interceptor.DecisionDeny},
			{Type: "connect", Addr: "127.0.0.1", Port: 8080, Decision: interceptor.DecisionAllow},
		},
		Findings: []FindingRecord{
			{
				SessionID:     "sess-123",
				RuleID:        "secret-access",
				Severity:      "high",
				ResourceClass: "credential",
				Title:         "Credential Access",
				Detail:        "~/.ssh/id_rsa",
			},
		},
		Grants: []GrantRecord{
			{SessionID: "sess-123", Subject: "agent", ResourceClass: "workspace", Action: "allow"},
		},
	}

	rr := BuildRenderedReport(rep)
	if rr.Verdict != detector.VerdictInvasive {
		t.Fatalf("Verdict = %s, want Invasive", rr.Verdict)
	}
	if rr.Visibility != detector.VisibilityLow {
		t.Fatalf("Visibility = %s, want Low (net=blind)", rr.Visibility)
	}
	if len(rr.Destinations) != 1 || rr.Destinations[0] != "127.0.0.1:8080" {
		t.Fatalf("unexpected Destinations: %+v", rr.Destinations)
	}
	if len(rr.Blocked) != 1 {
		t.Fatalf("unexpected Blocked: %+v", rr.Blocked)
	}

	text := RenderReportText(rr)
	if strings.Contains(text, "\x1b[") {
		t.Fatalf("RenderReportText leaked ANSI escape sequence:\n%s", text)
	}
	for _, want := range []string{"Verdict:", "Visibility:", "BlindSpots:", "Findings", "Destinations", "Grants", "Blocked"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing section %q:\n%s", want, text)
		}
	}

	var buf bytes.Buffer
	if err := RenderReportJSON(&buf, rr); err != nil {
		t.Fatalf("RenderReportJSON: %v", err)
	}
	var decoded RenderedReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal rendered json: %v", err)
	}
	if decoded.SessionID != "sess-123" || decoded.Verdict != detector.VerdictInvasive {
		t.Fatalf("unexpected decoded report: %+v", decoded)
	}
}

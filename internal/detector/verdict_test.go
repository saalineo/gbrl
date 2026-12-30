package detector

import (
	"strings"
	"testing"

	"github.com/local/gbrl/internal/capture"
)

func TestComputeVerdict_VisibilityDowngrades(t *testing.T) {
	fullCaps := capture.Capabilities{
		"fs":   capture.SignalFull,
		"net":  capture.SignalFull,
		"proc": capture.SignalFull,
	}

	// Full visibility with no findings -> Normal + Full, still explicitly notes blind_spots.
	res := ComputeVerdict(nil, fullCaps, 0)
	if res.Verdict != VerdictNormal || res.Visibility != VisibilityFull {
		t.Fatalf("got (%s, %s), want (Normal, Full)", res.Verdict, res.Visibility)
	}
	if !strings.Contains(res.Summary, "blind_spots=") {
		t.Fatalf("Normal summary must display blind_spots: %q", res.Summary)
	}

	// Lost > 0 downgrades Full -> Low.
	resLost := ComputeVerdict(nil, fullCaps, 3)
	if resLost.Visibility != VisibilityLow {
		t.Fatalf("lost=3 visibility = %s, want Low", resLost.Visibility)
	}
	if len(resLost.BlindSpots) == 0 || !strings.Contains(resLost.Summary, "lost_events=3") {
		t.Fatalf("expected lost_events=3 in blind spots, got %+v", resLost)
	}

	// Partial capability downgrades Full -> Partial.
	partialCaps := capture.Capabilities{
		"fs":   capture.SignalFull,
		"net":  capture.SignalPartial,
		"proc": capture.SignalFull,
	}
	resPartial := ComputeVerdict(nil, partialCaps, 0)
	if resPartial.Visibility != VisibilityPartial {
		t.Fatalf("partial caps visibility = %s, want Partial", resPartial.Visibility)
	}

	// Blind capability downgrades to Low and surfaces blind spot.
	blindCaps := capture.Capabilities{
		"fs":   capture.SignalFull,
		"net":  capture.SignalBlind,
		"proc": capture.SignalFull,
	}
	resBlind := ComputeVerdict(nil, blindCaps, 0)
	if resBlind.Visibility != VisibilityLow {
		t.Fatalf("blind caps visibility = %s, want Low", resBlind.Visibility)
	}
	if !strings.Contains(resBlind.Summary, "net=blind") {
		t.Fatalf("expected net=blind in summary, got %q", resBlind.Summary)
	}
}

func TestComputeVerdict_SeverityLevels(t *testing.T) {
	caps := capture.Capabilities{"fs": capture.SignalFull, "net": capture.SignalFull, "proc": capture.SignalFull}

	// 1 suspicious -> Telemetry.
	res1 := ComputeVerdict([]Finding{{RuleID: "identity-cluster", Severity: SeveritySuspicious}}, caps, 0)
	if res1.Verdict != VerdictTelemetry {
		t.Fatalf("1 suspicious verdict = %s, want Telemetry", res1.Verdict)
	}

	// 2 suspicious -> Invasive.
	res2 := ComputeVerdict([]Finding{
		{RuleID: "identity-cluster", Severity: SeveritySuspicious},
		{RuleID: "local-port-scan", Severity: SeveritySuspicious},
	}, caps, 0)
	if res2.Verdict != VerdictInvasive {
		t.Fatalf("2 suspicious verdict = %s, want Invasive", res2.Verdict)
	}

	// 1 high -> Invasive.
	resHigh := ComputeVerdict([]Finding{{RuleID: "secret-access", Severity: SeverityHigh}}, caps, 0)
	if resHigh.Verdict != VerdictInvasive {
		t.Fatalf("high severity verdict = %s, want Invasive", resHigh.Verdict)
	}
}

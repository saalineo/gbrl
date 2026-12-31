package detector

import (
	"fmt"
	"sort"
	"strings"

	"github.com/local/gbrl/internal/capture"
)

// Verdict summarizes the overall behavioral assessment of a session.
type Verdict string

const (
	VerdictNormal    Verdict = "Normal"
	VerdictTelemetry Verdict = "Telemetry"
	VerdictInvasive  Verdict = "Invasive"
)

// VisibilityRating describes how complete telemetry coverage was during a session.
type VisibilityRating string

const (
	VisibilityFull    VisibilityRating = "Full"
	VisibilityPartial VisibilityRating = "Partial"
	VisibilityLow     VisibilityRating = "Low"
)

// VerdictResult holds the computed session verdict, visibility rating, and any
// observability blind spots that must be displayed alongside the verdict.
type VerdictResult struct {
	Verdict    Verdict          `json:"verdict"`
	Visibility VisibilityRating `json:"visibility"`
	BlindSpots []string         `json:"blind_spots"`
	Summary    string           `json:"summary"`
}

// ComputeVerdict computes the session Verdict and VisibilityRating from
// behavioral findings, backend Capabilities, and dropped event count.
func ComputeVerdict(findings []Finding, caps capture.Capabilities, lost uint64) VerdictResult {
	verdict := computeBehaviorVerdict(findings)
	visibility, blindSpots := computeVisibility(caps, lost)

	summary := fmt.Sprintf("verdict=%s visibility=%s", verdict, visibility)
	if len(blindSpots) > 0 {
		summary += " blind_spots=[" + strings.Join(blindSpots, ", ") + "]"
	} else {
		summary += " blind_spots=[none]"
	}

	return VerdictResult{
		Verdict:    verdict,
		Visibility: visibility,
		BlindSpots: blindSpots,
		Summary:    summary,
	}
}

func computeBehaviorVerdict(findings []Finding) Verdict {
	if len(findings) == 0 {
		return VerdictNormal
	}
	var suspiciousCount int
	for _, f := range findings {
		switch f.Severity {
		case SeverityConfirmed, SeverityCritical, SeverityHigh:
			return VerdictInvasive
		case SeveritySuspicious:
			suspiciousCount++
		}
	}
	if suspiciousCount >= 2 {
		return VerdictInvasive
	}
	return VerdictTelemetry
}

func computeVisibility(caps capture.Capabilities, lost uint64) (VisibilityRating, []string) {
	var blindSpots []string
	hasBlind := false
	hasPartial := false

	domains := []string{"fs", "net", "proc"}
	seen := make(map[string]bool, len(domains))
	for _, d := range domains {
		seen[d] = true
		lvl := caps.Level(d)
		switch lvl {
		case capture.SignalBlind:
			hasBlind = true
			blindSpots = append(blindSpots, fmt.Sprintf("%s=%s", d, lvl.String()))
		case capture.SignalPartial:
			hasPartial = true
			blindSpots = append(blindSpots, fmt.Sprintf("%s=%s", d, lvl.String()))
		}
	}

	var extra []string
	for d := range caps {
		if !seen[d] {
			extra = append(extra, d)
		}
	}
	sort.Strings(extra)
	for _, d := range extra {
		lvl := caps.Level(d)
		switch lvl {
		case capture.SignalBlind:
			hasBlind = true
			blindSpots = append(blindSpots, fmt.Sprintf("%s=%s", d, lvl.String()))
		case capture.SignalPartial:
			hasPartial = true
			blindSpots = append(blindSpots, fmt.Sprintf("%s=%s", d, lvl.String()))
		}
	}

	if lost > 0 {
		blindSpots = append(blindSpots, fmt.Sprintf("lost_events=%d", lost))
	}

	switch {
	case lost > 0 || hasBlind || len(caps) == 0:
		return VisibilityLow, blindSpots
	case hasPartial:
		return VisibilityPartial, blindSpots
	default:
		return VisibilityFull, blindSpots
	}
}

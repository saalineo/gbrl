package store

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/local/gbrl/internal/detector"
	"github.com/local/gbrl/internal/interceptor"
)

// RenderedReport is the structured summary answering what was accessed, sent,
// blocked, and unobserved for a watch session.
type RenderedReport struct {
	SessionID    string                    `json:"session_id"`
	Command      string                    `json:"command,omitempty"`
	Profile      string                    `json:"profile,omitempty"`
	Verdict      detector.Verdict          `json:"verdict"`
	Visibility   detector.VisibilityRating `json:"visibility"`
	BlindSpots   []string                  `json:"blind_spots"`
	Findings     []FindingRecord           `json:"findings"`
	Accessed     []string                  `json:"accessed"`
	Destinations []string                  `json:"destinations"`
	Blocked      []string                  `json:"blocked"`
	Grants       []GrantRecord             `json:"grants"`
	EventCount   int                       `json:"event_count"`
	Lost         uint64                    `json:"lost"`
	Duration     string                    `json:"duration,omitempty"`
}

// BuildRenderedReport converts a persisted SessionReport into a RenderedReport
// with computed Verdict, Visibility, BlindSpots, Accessed, Destinations, and Blocked lists.
func BuildRenderedReport(rep SessionReport) RenderedReport {
	df := make([]detector.Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		df = append(df, detector.Finding{
			RuleID:        f.RuleID,
			Severity:      detector.Severity(f.Severity),
			ResourceClass: f.ResourceClass,
			Title:         f.Title,
			Timestamp:     f.Timestamp,
		})
	}
	vr := detector.ComputeVerdict(df, rep.Session.Capabilities, rep.Session.Lost)

	accessedSet := make(map[string]struct{})
	destSet := make(map[string]struct{})
	blockedSet := make(map[string]struct{})

	for _, ev := range rep.Events {
		if ev.Path != "" {
			accessedSet[ev.Path] = struct{}{}
		}
		if ev.Addr != "" {
			dest := ev.Addr
			if ev.Port > 0 {
				dest = fmt.Sprintf("%s:%d", ev.Addr, ev.Port)
			}
			destSet[dest] = struct{}{}
		}
		if ev.Decision == interceptor.DecisionDeny {
			target := ev.Path
			if target == "" && ev.Addr != "" {
				target = fmt.Sprintf("%s:%d", ev.Addr, ev.Port)
			}
			if target == "" {
				target = ev.Type
			}
			blockedSet[fmt.Sprintf("%s(%s)", ev.Type, target)] = struct{}{}
		}
	}

	for _, fl := range rep.Flows {
		if fl.DstAddr != "" {
			dest := fl.DstAddr
			if fl.DstPort > 0 {
				dest = fmt.Sprintf("%s:%d", fl.DstAddr, fl.DstPort)
			}
			destSet[dest] = struct{}{}
		}
	}

	var dur string
	if !rep.Session.StartedAt.IsZero() && !rep.Session.EndedAt.IsZero() && rep.Session.EndedAt.After(rep.Session.StartedAt) {
		dur = rep.Session.EndedAt.Sub(rep.Session.StartedAt).Round(time.Millisecond).String()
	}

	findings := rep.Findings
	if findings == nil {
		findings = []FindingRecord{}
	}
	grants := rep.Grants
	if grants == nil {
		grants = []GrantRecord{}
	}
	blindSpots := vr.BlindSpots
	if blindSpots == nil {
		blindSpots = []string{}
	}

	return RenderedReport{
		SessionID:    rep.Session.ID,
		Command:      rep.Session.Command,
		Profile:      rep.Session.Profile,
		Verdict:      vr.Verdict,
		Visibility:   vr.Visibility,
		BlindSpots:   blindSpots,
		Findings:     findings,
		Accessed:     sortedKeys(accessedSet),
		Destinations: sortedKeys(destSet),
		Blocked:      sortedKeys(blockedSet),
		Grants:       grants,
		EventCount:   len(rep.Events),
		Lost:         rep.Session.Lost,
		Duration:     dur,
	}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RenderReportJSON encodes r as pretty-printed JSON to w.
func RenderReportJSON(w io.Writer, r RenderedReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// RenderReportText formats r as ANSI-escaped, human-readable terminal output.
func RenderReportText(r RenderedReport) string {
	var b strings.Builder

	if r.SessionID != "" {
		fmt.Fprintf(&b, "Session:      %s\n", EscapeTerminal(r.SessionID))
	}
	if r.Command != "" {
		fmt.Fprintf(&b, "Command:      %s\n", EscapeTerminal(r.Command))
	}
	if r.Profile != "" {
		fmt.Fprintf(&b, "Profile:      %s\n", EscapeTerminal(r.Profile))
	}
	fmt.Fprintf(&b, "Verdict:      %s\n", EscapeTerminal(string(r.Verdict)))
	fmt.Fprintf(&b, "Visibility:   %s\n", EscapeTerminal(string(r.Visibility)))
	if len(r.BlindSpots) > 0 {
		escaped := make([]string, len(r.BlindSpots))
		for i, bs := range r.BlindSpots {
			escaped[i] = EscapeTerminal(bs)
		}
		fmt.Fprintf(&b, "BlindSpots:   %s\n", strings.Join(escaped, ", "))
	} else {
		fmt.Fprintln(&b, "BlindSpots:   none")
	}

	if r.Duration != "" {
		fmt.Fprintf(&b, "events: %d, lost: %d, duration: %s\n", r.EventCount, r.Lost, EscapeTerminal(r.Duration))
	} else {
		fmt.Fprintf(&b, "events: %d, lost: %d\n", r.EventCount, r.Lost)
	}

	fmt.Fprintf(&b, "\nFindings (%d):\n", len(r.Findings))
	if len(r.Findings) == 0 {
		fmt.Fprintln(&b, "  (none)")
	} else {
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "  - [%s] %s: %s (%s)\n",
				EscapeTerminal(f.Severity),
				EscapeTerminal(f.RuleID),
				EscapeTerminal(f.Title),
				EscapeTerminal(f.Detail),
			)
		}
	}

	fmt.Fprintf(&b, "\nAccessed (%d):\n", len(r.Accessed))
	if len(r.Accessed) == 0 {
		fmt.Fprintln(&b, "  (none)")
	} else {
		for _, p := range r.Accessed {
			fmt.Fprintf(&b, "  - %s\n", EscapeTerminal(p))
		}
	}

	fmt.Fprintf(&b, "\nDestinations (%d):\n", len(r.Destinations))
	if len(r.Destinations) == 0 {
		fmt.Fprintln(&b, "  (none)")
	} else {
		for _, d := range r.Destinations {
			fmt.Fprintf(&b, "  - %s\n", EscapeTerminal(d))
		}
	}

	fmt.Fprintf(&b, "\nBlocked (%d):\n", len(r.Blocked))
	if len(r.Blocked) == 0 {
		fmt.Fprintln(&b, "  (none)")
	} else {
		for _, bl := range r.Blocked {
			fmt.Fprintf(&b, "  - %s\n", EscapeTerminal(bl))
		}
	}

	fmt.Fprintf(&b, "\nGrants (%d):\n", len(r.Grants))
	if len(r.Grants) == 0 {
		fmt.Fprintln(&b, "  (none)")
	} else {
		for _, g := range r.Grants {
			fmt.Fprintf(&b, "  - %s -> %s (%s)\n",
				EscapeTerminal(g.Subject),
				EscapeTerminal(g.ResourceClass),
				EscapeTerminal(g.Action),
			)
			if isDangerousGrantRecord(g) {
				fmt.Fprintf(&b, "    WARNING: DANGEROUS GRANT ACTIVE (%s: %s)\n",
					EscapeTerminal(g.ResourceClass),
					EscapeTerminal(g.Subject),
				)
			}
		}
	}

	return b.String()
}

func isDangerousGrantRecord(g GrantRecord) bool {
	rc := strings.ToLower(g.ResourceClass)
	subj := strings.ToLower(g.Subject)
	return rc == "docker-socket" || rc == "ssh-agent" || rc == "dbus" ||
		strings.Contains(subj, "docker")
}

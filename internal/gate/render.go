package gate

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/local/gbrl/internal/interceptor"
	"golang.org/x/sys/unix"
)

// Deterministic CLI exit codes for gate verdicts and runtime/usage failures.
const (
	ExitPass  = 0
	ExitError = 1
	ExitWarn  = 2
	ExitBlock = 3
)

const (
	jsonSchemaVersion = "1.0"
	defaultBoxWidth   = 80
	minBoxWidth       = 60
	trustBarWidth     = 20
)

// RenderOptions configures terminal and JSON rendering.
type RenderOptions struct {
	// JSON selects machine-readable JSON output instead of the terminal label.
	JSON bool

	// NoColor disables ANSI color escape sequences regardless of terminal state.
	NoColor bool

	// ForceColor enables ANSI color escape sequences for non-TTY writers
	// unless disabled by NoColor or a non-empty NO_COLOR environment variable.
	ForceColor bool

	// ASCII uses plain ASCII box-drawing characters (+, -, |) instead of Unicode.
	ASCII bool

	// Width sets the target total width of the terminal box (default 80, min 60).
	Width int

	// IncludeRawEvents includes individual recorded CallRecord events inside
	// SyscallSummary.Events when rendering JSON.
	IncludeRawEvents bool

	// Syscalls optionally supplies a pre-computed raw syscall summary.
	Syscalls *SyscallSummary

	// ForensicReportPath optionally records the saved forensic bundle path for JSON output.
	ForensicReportPath string
}

// SyscallCount aggregates counts and targets for a single raw syscall or WASI hook.
type SyscallCount struct {
	Name       string   `json:"name"`
	Normalized string   `json:"normalized"`
	Category   string   `json:"category"`
	Total      int      `json:"total"`
	Allowed    int      `json:"allowed"`
	Denied     int      `json:"denied"`
	Targets    []string `json:"targets,omitempty"`
}

// RawSyscallEvent is a JSON-serializable snapshot of a recorded CallRecord.
type RawSyscallEvent struct {
	Timestamp   time.Time `json:"timestamp,omitempty"`
	Engine      string    `json:"engine,omitempty"`
	PID         int32     `json:"pid,omitempty"`
	Category    string    `json:"category"`
	Type        string    `json:"type"`
	Normalized  string    `json:"normalized"`
	SyscallNr   uint64    `json:"syscall_nr,omitempty"`
	Path        string    `json:"path,omitempty"`
	FD          int32     `json:"fd,omitempty"`
	DataSize    int       `json:"data_size,omitempty"`
	Addr        string    `json:"addr,omitempty"`
	Port        uint16    `json:"port,omitempty"`
	ClockID     uint32    `json:"clock_id,omitempty"`
	Args        []string  `json:"args,omitempty"`
	Entropy     float64   `json:"entropy,omitempty"`
	HighEntropy bool      `json:"high_entropy,omitempty"`
	Decision    string    `json:"decision"`
	DryRun      bool      `json:"dry_run,omitempty"`
}

// SyscallSummary summarizes raw intercepted syscall/WASI telemetry.
type SyscallSummary struct {
	TotalEvents   int               `json:"total_events"`
	AllowedEvents int               `json:"allowed_events"`
	DeniedEvents  int               `json:"denied_events"`
	TimedOut      bool              `json:"timed_out"`
	GuestExitCode uint32            `json:"guest_exit_code"`
	ByCategory    map[string]int    `json:"by_category"`
	ByDecision    map[string]int    `json:"by_decision"`
	Syscalls      []SyscallCount    `json:"syscalls"`
	Events        []RawSyscallEvent `json:"events,omitempty"`
}

// JSONReport is the machine-readable output emitted in --json mode.
type JSONReport struct {
	SchemaVersion      string         `json:"schema_version"`
	ExitCode           int            `json:"exit_code"`
	ForensicReportPath string         `json:"forensic_report_path,omitempty"`
	NutritionLabel     NutritionLabel `json:"nutrition_label"`
	TrustScore         TrustReport    `json:"trust_score"`
	SyscallSummary     SyscallSummary `json:"syscall_summary"`
}

// ExitCodeForVerdict maps a Trust Score Verdict to its deterministic exit code:
// PASS -> 0, WARN -> 2, BLOCK -> 3, unknown -> 1.
func ExitCodeForVerdict(v Verdict) int {
	switch v {
	case VerdictPass:
		return ExitPass
	case VerdictWarn:
		return ExitWarn
	case VerdictBlock:
		return ExitBlock
	default:
		return ExitError
	}
}

// ExitCode returns ExitError (1) when err is non-nil, and otherwise delegates
// to ExitCodeForVerdict.
func ExitCode(v Verdict, err error) int {
	if err != nil {
		return ExitError
	}
	return ExitCodeForVerdict(v)
}

// ExitCode returns the deterministic exit code for this TrustReport.
func (r TrustReport) ExitCode() int {
	return ExitCodeForVerdict(r.Verdict)
}

// ExitCode returns the deterministic exit code for this NutritionLabel.
func (n NutritionLabel) ExitCode() int {
	return ExitCodeForVerdict(n.Trust.Verdict)
}

// SummarizeSyscalls builds a SyscallSummary from a Runner Result.
func SummarizeSyscalls(res *Result, includeRawEvents bool) SyscallSummary {
	if res == nil {
		return emptySyscallSummary()
	}
	summary := SummarizeEvents(res.Events, includeRawEvents)
	summary.TimedOut = res.TimedOut
	summary.GuestExitCode = res.ExitCode
	return summary
}

// SummarizeEvents aggregates a slice of CallRecord events into a deterministic
// SyscallSummary.
func SummarizeEvents(events []interceptor.CallRecord, includeRawEvents bool) SyscallSummary {
	summary := emptySyscallSummary()
	summary.TotalEvents = len(events)

	type aggEntry struct {
		count   SyscallCount
		targets map[string]struct{}
	}
	byName := make(map[string]*aggEntry)

	if includeRawEvents && len(events) > 0 {
		summary.Events = make([]RawSyscallEvent, 0, len(events))
	}

	for _, ev := range events {
		norm := interceptor.NormalizeEventName(ev.Type)
		cat := string(ev.Category)
		if cat == "" {
			cat = string(interceptor.NormalizeCategory(ev.Type, ev.HighEntropy))
		}
		decName := ev.Decision.String()

		summary.ByCategory[cat]++
		summary.ByDecision[decName]++

		denied := isDeniedDecision(ev.Decision)
		allowed := ev.Decision == interceptor.DecisionAllow || ev.Decision == interceptor.DecisionAllowAndLog
		if denied {
			summary.DeniedEvents++
		} else if allowed {
			summary.AllowedEvents++
		}

		rawName := ev.Type
		if rawName == "" {
			rawName = norm
		}
		entry, ok := byName[rawName]
		if !ok {
			entry = &aggEntry{
				count: SyscallCount{
					Name:       rawName,
					Normalized: norm,
					Category:   cat,
				},
				targets: make(map[string]struct{}),
			}
			byName[rawName] = entry
		}
		entry.count.Total++
		if denied {
			entry.count.Denied++
		} else if allowed {
			entry.count.Allowed++
		}

		if target := eventTarget(ev); target != "" {
			entry.targets[target] = struct{}{}
		}

		if includeRawEvents {
			var argsCopy []string
			if len(ev.Args) > 0 {
				argsCopy = make([]string, len(ev.Args))
				copy(argsCopy, ev.Args)
			}
			summary.Events = append(summary.Events, RawSyscallEvent{
				Timestamp:   ev.Timestamp,
				Engine:      string(ev.Engine),
				PID:         ev.PID,
				Category:    cat,
				Type:        ev.Type,
				Normalized:  norm,
				SyscallNr:   ev.SyscallNr,
				Path:        ev.Path,
				FD:          ev.FD,
				DataSize:    ev.DataSize,
				Addr:        ev.Addr,
				Port:        ev.Port,
				ClockID:     ev.ClockID,
				Args:        argsCopy,
				Entropy:     ev.Entropy,
				HighEntropy: ev.HighEntropy,
				Decision:    decName,
				DryRun:      ev.DryRun,
			})
		}
	}

	if len(byName) > 0 {
		summary.Syscalls = make([]SyscallCount, 0, len(byName))
		for _, entry := range byName {
			entry.count.Targets = sortedKeys(entry.targets)
			summary.Syscalls = append(summary.Syscalls, entry.count)
		}
		slices.SortFunc(summary.Syscalls, func(a, b SyscallCount) int {
			if a.Total != b.Total {
				return b.Total - a.Total
			}
			return strings.Compare(a.Name, b.Name)
		})
	}

	return summary
}

func emptySyscallSummary() SyscallSummary {
	return SyscallSummary{
		ByCategory: make(map[string]int),
		ByDecision: make(map[string]int),
		Syscalls:   []SyscallCount{},
	}
}

func eventTarget(ev interceptor.CallRecord) string {
	if ev.Path != "" {
		return ev.Path
	}
	if ev.Addr != "" {
		if ev.Port > 0 {
			return fmt.Sprintf("%s:%d", ev.Addr, ev.Port)
		}
		return ev.Addr
	}
	return ""
}

// BuildJSONReport assembles the machine-readable JSONReport containing the full
// NutritionLabel, TrustScore, raw SyscallSummary, and deterministic ExitCode.
func BuildJSONReport(label NutritionLabel, res *Result, opts ...RenderOptions) JSONReport {
	var opt RenderOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	normalizedLabel := normalizeLabelForJSON(label)
	var summary SyscallSummary
	switch {
	case opt.Syscalls != nil:
		summary = normalizeSummaryForJSON(*opt.Syscalls)
	case res != nil:
		summary = SummarizeSyscalls(res, opt.IncludeRawEvents)
	default:
		summary = emptySyscallSummary()
	}

	return JSONReport{
		SchemaVersion:      jsonSchemaVersion,
		ExitCode:           normalizedLabel.ExitCode(),
		ForensicReportPath: opt.ForensicReportPath,
		NutritionLabel:     normalizedLabel,
		TrustScore:         normalizedLabel.Trust,
		SyscallSummary:     summary,
	}
}

func normalizeLabelForJSON(label NutritionLabel) NutritionLabel {
	if label.Trust.Deductions == nil {
		label.Trust.Deductions = []Deduction{}
	}
	if label.Capabilities == nil {
		label.Capabilities = []CapabilityFact{}
	}
	if label.DeclaredVsObserved != nil {
		diffCopy := *label.DeclaredVsObserved
		if diffCopy.Entries == nil {
			diffCopy.Entries = []CapabilityDiffEntry{}
		}
		label.DeclaredVsObserved = &diffCopy
	}
	return label
}

func normalizeSummaryForJSON(s SyscallSummary) SyscallSummary {
	if s.ByCategory == nil {
		s.ByCategory = make(map[string]int)
	}
	if s.ByDecision == nil {
		s.ByDecision = make(map[string]int)
	}
	if s.Syscalls == nil {
		s.Syscalls = []SyscallCount{}
	}
	return s
}

// Render writes either JSON (when opt.JSON is true) or the box-drawn terminal
// Nutrition Label to w.
func Render(w io.Writer, label NutritionLabel, res *Result, opts ...RenderOptions) error {
	var opt RenderOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.JSON {
		return RenderJSON(w, label, res, opt)
	}
	if opt.Syscalls == nil && res != nil {
		s := SummarizeSyscalls(res, false)
		opt.Syscalls = &s
	}
	return RenderTerminal(w, label, opt)
}

// RenderResult generates a NutritionLabel from Result, renders it according to
// renderOpts, and returns the label alongside its deterministic exit code.
func (r *Result) Render(w io.Writer, labelOpts LabelOptions, renderOpts ...RenderOptions) (NutritionLabel, int, error) {
	if r == nil {
		return NutritionLabel{}, ExitError, fmt.Errorf("gate: nil result")
	}
	label, err := r.NutritionLabel(labelOpts)
	if err != nil {
		return NutritionLabel{}, ExitError, err
	}
	if err := Render(w, label, r, renderOpts...); err != nil {
		return label, ExitError, err
	}
	return label, label.ExitCode(), nil
}

// RenderJSON encodes the full NutritionLabel, TrustScore, and raw SyscallSummary
// as indented JSON to w.
func RenderJSON(w io.Writer, label NutritionLabel, res *Result, opts ...RenderOptions) error {
	if w == nil {
		return fmt.Errorf("gate: nil output writer")
	}
	report := BuildJSONReport(label, res, opts...)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("gate: encode json report: %w", err)
	}
	return nil
}

// FormatTerminal renders the terminal box-drawn Behavioral Nutrition Label to a string.
func FormatTerminal(label NutritionLabel, opts ...RenderOptions) string {
	var b strings.Builder
	_ = RenderTerminal(&b, label, opts...)
	return b.String()
}

// RenderTerminal writes a high-contrast ASCII/Unicode box-drawn Behavioral
// Nutrition Label to w, color-coded by severity with NO_COLOR support.
func RenderTerminal(w io.Writer, label NutritionLabel, opts ...RenderOptions) error {
	if w == nil {
		return fmt.Errorf("gate: nil output writer")
	}
	var opt RenderOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	width := opt.Width
	if width <= 0 {
		width = defaultBoxWidth
	}
	if width < minBoxWidth {
		width = minBoxWidth
	}
	innerWidth := width - 4 // "│ " + content + " │"

	pal := newPalette(shouldUseColor(w, opt))
	g := newBoxGlyphs(opt.ASCII)

	var b strings.Builder

	writeBorder := func(left, fill, right string) {
		b.WriteString(left)
		b.WriteString(strings.Repeat(fill, width-2))
		b.WriteString(right)
		b.WriteByte('\n')
	}

	writeLine := func(content string) {
		vw := visibleWidth(content)
		pad := 0
		if vw < innerWidth {
			pad = innerWidth - vw
		}
		b.WriteString(g.vert)
		b.WriteByte(' ')
		b.WriteString(content)
		if pad > 0 {
			b.WriteString(strings.Repeat(" ", pad))
		}
		b.WriteByte(' ')
		b.WriteString(g.vert)
		b.WriteByte('\n')
	}

	// Top title bar.
	writeBorder(g.topLeft, g.horiz, g.topRight)
	titleLeft := pal.bold + "BEHAVIORAL NUTRITION LABEL" + pal.reset
	badgeText := fmt.Sprintf("[%s] %d/100", verdictLabel(label.Trust.Verdict), label.Trust.Score)
	titleRight := pal.verdict(label.Trust.Verdict) + badgeText + pal.reset
	gap := innerWidth - visibleWidth(titleLeft) - visibleWidth(titleRight)
	if gap < 1 {
		gap = 1
	}
	writeLine(titleLeft + strings.Repeat(" ", gap) + titleRight)
	writeBorder(g.dblLeft, g.dblHoriz, g.dblRight)

	// Header metadata.
	pluginName := sanitizeText(label.Header.PluginName)
	if pluginName == "" {
		pluginName = "(unknown)"
	}
	writeKeyValueLines(writeLine, "Plugin   : ", pluginName, innerWidth, opt.ASCII)

	if sha := sanitizeText(label.Header.SHA256); sha != "" {
		writeKeyValueLines(writeLine, "SHA-256  : ", sha, innerWidth, opt.ASCII)
	}

	runtimeStr := sanitizeText(label.Header.Runtime)
	if runtimeStr == "" {
		runtimeStr = "unknown"
	}
	if label.Header.Format != "" {
		runtimeStr = fmt.Sprintf("%s (%s)", runtimeStr, sanitizeText(string(label.Header.Format)))
	}
	timingsStr := fmt.Sprintf("Startup: %dms   Execution: %dms",
		label.Header.StartupTimeMs, label.Header.ExecutionTimeMs)
	runtimePrefix := "Runtime  : "
	if len(runtimePrefix)+utf8.RuneCountInString(runtimeStr)+3+utf8.RuneCountInString(timingsStr) <= innerWidth {
		space := innerWidth - len(runtimePrefix) - utf8.RuneCountInString(runtimeStr) - utf8.RuneCountInString(timingsStr)
		writeLine(runtimePrefix + runtimeStr + strings.Repeat(" ", space) + timingsStr)
	} else {
		writeKeyValueLines(writeLine, runtimePrefix, runtimeStr, innerWidth, opt.ASCII)
		writeKeyValueLines(writeLine, "Timings  : ", timingsStr, innerWidth, opt.ASCII)
	}

	// Trust score bar + cutoffs.
	profile := sanitizeText(label.Trust.Profile)
	if profile == "" {
		profile = "default"
	}
	grade := sanitizeText(label.Trust.Grade)
	if grade == "" {
		grade = "?"
	}
	bar := renderTrustBar(label.Trust.Score, g, pal, label.Trust.Verdict)
	trustLine := fmt.Sprintf("Trust    : %s  %s%d/100  Grade %s%s  (profile: %s)",
		bar, pal.verdict(label.Trust.Verdict), label.Trust.Score, grade, pal.reset, profile)
	if visibleWidth(trustLine) <= innerWidth {
		writeLine(trustLine)
	} else {
		compact := fmt.Sprintf("Trust    : %s%d/100 Grade %s (%s)%s",
			pal.verdict(label.Trust.Verdict), label.Trust.Score, grade, profile, pal.reset)
		writeLine(compact)
	}

	cutoffs := fmt.Sprintf("Cutoffs  : %sPASS >= %d%s   %sWARN >= %d%s   %sBLOCK < %d%s",
		pal.green, label.Trust.MinScore, pal.reset,
		pal.yellow, label.Trust.WarnScore, pal.reset,
		pal.red, label.Trust.WarnScore, pal.reset)
	writeLine(cutoffs)

	if opt.Syscalls != nil && (opt.Syscalls.TotalEvents > 0 || opt.Syscalls.TimedOut) {
		sysVal := fmt.Sprintf("%d total (%d allowed, %d denied)",
			opt.Syscalls.TotalEvents, opt.Syscalls.AllowedEvents, opt.Syscalls.DeniedEvents)
		if opt.Syscalls.TimedOut {
			sysVal += " [TIMED OUT]"
		}
		writeKeyValueLines(writeLine, "Syscalls : ", sysVal, innerWidth, opt.ASCII)
	}

	// Nutrition Facts table.
	writeBorder(g.midLeft, g.horiz, g.midRight)
	writeLine(pal.bold + "NUTRITION FACTS" + pal.reset)

	const (
		capW  = 20
		cntW  = 5
		riskW = 6
		colGap = 2
	)
	targW := innerWidth - capW - cntW - riskW - (colGap * 3)
	if targW < 12 {
		targW = 12
	}

	headerRow := padRight("Capability", capW) + "  " +
		padLeft("Count", cntW) + "  " +
		padRight("Risk", riskW) + "  " +
		"Top Targets"
	writeLine(pal.bold + headerRow + pal.reset)
	writeLine(strings.Repeat(g.horiz, capW) + "  " +
		strings.Repeat(g.horiz, cntW) + "  " +
		strings.Repeat(g.horiz, riskW) + "  " +
		strings.Repeat(g.horiz, targW))

	if len(label.Capabilities) == 0 {
		writeLine(pal.dim + "No capabilities recorded." + pal.reset)
	} else {
		indentPrefix := strings.Repeat(" ", capW+cntW+riskW+(colGap*3))
		for _, c := range label.Capabilities {
			capCol := padRight(truncateText(sanitizeText(c.Name), capW, opt.ASCII), capW)
			cntCol := padLeft(fmt.Sprintf("%d", c.ObservedCount), cntW)
			riskText := padRight(string(c.RiskLevel), riskW)
			riskCol := pal.risk(c.RiskLevel) + riskText + pal.reset

			targetStr := "-"
			if len(c.TopTargets) > 0 {
				sanitized := make([]string, 0, len(c.TopTargets))
				for _, t := range c.TopTargets {
					if st := sanitizeText(t); st != "" {
						sanitized = append(sanitized, st)
					}
				}
				if len(sanitized) > 0 {
					targetStr = strings.Join(sanitized, ", ")
				}
			}
			wrappedTargets := wrapText(targetStr, targW)
			for i, tline := range wrappedTargets {
				if i == 0 {
					tCol := tline
					if targetStr == "-" {
						tCol = pal.dim + tline + pal.reset
					}
					writeLine(capCol + "  " + cntCol + "  " + riskCol + "  " + tCol)
				} else {
					writeLine(indentPrefix + tline)
				}
			}
		}
	}

	// Risk Deductions section.
	writeBorder(g.midLeft, g.horiz, g.midRight)
	writeLine(pal.bold + "RISK DEDUCTIONS" + pal.reset)
	if len(label.Trust.Deductions) == 0 {
		writeLine(pal.green + "None (no risk penalties applied)" + pal.reset)
	} else {
		const (
			ptsW  = 4
			riskNameW = 18
		)
		reasonW := innerWidth - ptsW - 2 - riskNameW - 2
		if reasonW < 16 {
			reasonW = 16
		}
		reasonIndent := strings.Repeat(" ", ptsW+2+riskNameW+2)
		for _, d := range label.Trust.Deductions {
			ptsText := padRight(fmt.Sprintf("-%d", d.Points), ptsW)
			ptsCol := pal.deduction(d.Points) + ptsText + pal.reset
			riskCol := padRight(truncateText(sanitizeText(string(d.Risk)), riskNameW, opt.ASCII), riskNameW)
			reasonLines := wrapText(sanitizeText(d.Reason), reasonW)
			for i, rline := range reasonLines {
				if i == 0 {
					writeLine(ptsCol + "  " + riskCol + "  " + rline)
				} else {
					writeLine(reasonIndent + rline)
				}
			}
		}
	}

	// Declared vs. Observed Diff section (when a manifest was provided).
	if label.DeclaredVsObserved != nil {
		writeBorder(g.midLeft, g.horiz, g.midRight)
		writeLine(pal.bold + "DECLARED VS. OBSERVED" + pal.reset)
		if !label.DeclaredVsObserved.HasUnexpected && len(label.DeclaredVsObserved.Unused) == 0 {
			writeLine(pal.green + "[MATCHED] All declared capabilities matched observed behavior." + pal.reset)
		} else {
			for _, e := range label.DeclaredVsObserved.Entries {
				if e.Status == DiffMatched {
					continue
				}
				tag := "[" + string(e.Status) + "]"
				tagColor := pal.yellow
				if e.Status == DiffUnexpected {
					tagColor = pal.red
				}
				msg := sanitizeText(e.Capability)
				if detail := sanitizeText(e.Detail); detail != "" {
					msg += ": " + detail
				}
				prefixPlain := padRight(tag, 12) + " "
				msgLines := wrapText(msg, innerWidth-len(prefixPlain))
				for i, mline := range msgLines {
					if i == 0 {
						writeLine(tagColor + padRight(tag, 12) + pal.reset + " " + mline)
					} else {
						writeLine(strings.Repeat(" ", len(prefixPlain)) + mline)
					}
				}
			}
		}
	}

	writeBorder(g.botLeft, g.horiz, g.botRight)

	_, err := io.WriteString(w, b.String())
	return err
}

func writeKeyValueLines(writeLine func(string), prefix, value string, innerWidth int, ascii bool) {
	prefixWidth := utf8.RuneCountInString(prefix)
	avail := innerWidth - prefixWidth
	if avail < 10 {
		writeLine(truncateText(prefix+value, innerWidth, ascii))
		return
	}
	lines := wrapText(value, avail)
	indent := strings.Repeat(" ", prefixWidth)
	for i, line := range lines {
		if i == 0 {
			writeLine(prefix + line)
		} else {
			writeLine(indent + line)
		}
	}
}

func verdictLabel(v Verdict) string {
	if v == "" {
		return "UNKNOWN"
	}
	return string(v)
}

func renderTrustBar(score int, g boxGlyphs, pal palette, v Verdict) string {
	clamped := max(0, min(score, baseTrustScore))
	filled := (clamped*trustBarWidth + baseTrustScore/2) / baseTrustScore
	if filled > trustBarWidth {
		filled = trustBarWidth
	}
	empty := trustBarWidth - filled
	return pal.verdict(v) + strings.Repeat(g.barFull, filled) + pal.reset +
		pal.dim + strings.Repeat(g.barEmpty, empty) + pal.reset
}

type boxGlyphs struct {
	topLeft, topRight string
	midLeft, midRight string
	dblLeft, dblRight string
	botLeft, botRight string
	horiz, dblHoriz   string
	vert              string
	barFull, barEmpty string
}

func newBoxGlyphs(ascii bool) boxGlyphs {
	if ascii {
		return boxGlyphs{
			topLeft: "+", topRight: "+",
			midLeft: "+", midRight: "+",
			dblLeft: "+", dblRight: "+",
			botLeft: "+", botRight: "+",
			horiz: "-", dblHoriz: "=",
			vert:    "|",
			barFull: "#", barEmpty: ".",
		}
	}
	return boxGlyphs{
		topLeft: "┌", topRight: "┐",
		midLeft: "├", midRight: "┤",
		dblLeft: "╞", dblRight: "╡",
		botLeft: "└", botRight: "┘",
		horiz: "─", dblHoriz: "═",
		vert:    "│",
		barFull: "█", barEmpty: "░",
	}
}

type palette struct {
	enabled bool
	reset   string
	bold    string
	dim     string
	red     string
	yellow  string
	green   string
	cyan    string
}

func newPalette(enabled bool) palette {
	if !enabled {
		return palette{}
	}
	return palette{
		enabled: true,
		reset:   "\x1b[0m",
		bold:    "\x1b[1m",
		dim:     "\x1b[2m",
		red:     "\x1b[1;91m",
		yellow:  "\x1b[1;93m",
		green:   "\x1b[1;92m",
		cyan:    "\x1b[96m",
	}
}

func (p palette) verdict(v Verdict) string {
	switch v {
	case VerdictPass:
		return p.green
	case VerdictWarn:
		return p.yellow
	case VerdictBlock:
		return p.red
	default:
		return p.bold
	}
}

func (p palette) risk(r RiskLevel) string {
	switch r {
	case RiskHigh:
		return p.red
	case RiskMedium:
		return p.yellow
	case RiskLow:
		return p.cyan
	default:
		return p.dim
	}
}

func (p palette) deduction(points int) string {
	switch {
	case points >= 30:
		return p.red
	case points >= 20:
		return p.yellow
	default:
		return p.cyan
	}
}

func shouldUseColor(w io.Writer, opt RenderOptions) bool {
	if opt.NoColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if opt.ForceColor {
		return true
	}
	if f, ok := w.(*os.File); ok {
		_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
		return err == nil
	}
	return true
}

// sanitizeText strips ANSI control characters and newlines from untrusted
// plugin strings (paths, names, args) so they cannot forge terminal output.
func sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func visibleWidth(s string) int {
	width := 0
	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		width++
		i += size
	}
	return width
}

func padRight(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func padLeft(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return strings.Repeat(" ", width-n) + s
}

func truncateText(s string, maxWidth int, ascii bool) string {
	if maxWidth <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxWidth {
		return s
	}
	ellipsis := "…"
	if ascii {
		ellipsis = "..."
	}
	eRunes := []rune(ellipsis)
	if maxWidth <= len(eRunes) {
		return string(runes[:maxWidth])
	}
	return string(runes[:maxWidth-len(eRunes)]) + ellipsis
}

func wrapText(s string, maxWidth int) []string {
	if maxWidth <= 0 {
		return []string{""}
	}
	if s == "" {
		return []string{""}
	}
	runes := []rune(s)
	if len(runes) <= maxWidth {
		return []string{s}
	}

	var lines []string
	for len(runes) > maxWidth {
		cut := maxWidth
		// Look back up to half the line for a natural break point.
		minCut := maxWidth / 2
		for i := maxWidth; i > minCut; i-- {
			prev := runes[i-1]
			if prev == ' ' || prev == ',' {
				cut = i
				break
			}
		}
		line := strings.TrimRight(string(runes[:cut]), " ")
		lines = append(lines, line)
		runes = []rune(strings.TrimLeft(string(runes[cut:]), " "))
	}
	if len(runes) > 0 {
		lines = append(lines, string(runes))
	}
	return lines
}

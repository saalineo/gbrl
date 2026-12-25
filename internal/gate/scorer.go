package gate

import (
	"fmt"

	"github.com/local/gbrl/internal/policy"
)

const (
	baseTrustScore = 100

	deductionExecveEscape     = 40
	deductionOutboundNetwork  = 30
	deductionSensitivePath    = 25
	deductionEntropyAlarm     = 25
	deductionUnexpectedWrites = 10
)

// Verdict represents the final gate decision derived from a Trust Score and
// threshold profile.
type Verdict string

const (
	VerdictPass  Verdict = "PASS"
	VerdictWarn  Verdict = "WARN"
	VerdictBlock Verdict = "BLOCK"
)

// RiskClass identifies a weighted behavioral risk category.
type RiskClass string

const (
	RiskExecveEscape     RiskClass = "execve_escape"
	RiskOutboundNetwork  RiskClass = "outbound_network"
	RiskSensitivePath    RiskClass = "sensitive_path"
	RiskEntropyAlarm     RiskClass = "entropy_alarm"
	RiskUnexpectedWrites RiskClass = "unexpected_writes"
)

// Deduction records a single risk-class penalty applied during trust scoring.
type Deduction struct {
	Risk   RiskClass `json:"risk"`
	Points int       `json:"points"`
	Reason string    `json:"reason"`
}

// ScoreOptions configures threshold profile resolution and overrides for Score.
type ScoreOptions struct {
	// Profile selects a named threshold profile from Policy (e.g. "default",
	// "strict", "permissive", or a custom YAML profile). When empty, Strict or
	// the policy's default_profile is used.
	Profile string

	// Strict selects the "strict" threshold profile when Profile is empty.
	Strict bool

	// MinScore overrides the selected profile's PASS cutoff when > 0
	// (equivalent to --min-score).
	MinScore int

	// WarnScore overrides the selected profile's WARN cutoff when > 0.
	WarnScore int

	// Policy supplies YAML-loaded threshold profiles. When nil, built-in
	// default profiles are used.
	Policy *policy.Policy
}

// TrustReport holds the deterministic 0–100 Trust Score, letter grade (A–F),
// gate verdict (PASS / WARN / BLOCK), applied deductions, and threshold profile.
type TrustReport struct {
	Score      int         `json:"score"`
	Grade      string      `json:"grade"`
	Verdict    Verdict     `json:"verdict"`
	Profile    string      `json:"profile"`
	MinScore   int         `json:"min_score"`
	WarnScore  int         `json:"warn_score"`
	Deductions []Deduction `json:"deductions"`
}

// Score extracts behavioral features from Result and computes its TrustReport.
func (r *Result) Score(opts ...ScoreOptions) (TrustReport, error) {
	return Score(r.Features(), opts...)
}

// Score computes a deterministic 0–100 Trust Score, letter grade (A–F), and
// PASS/WARN/BLOCK verdict from extracted BehavioralFeatures.
func Score(f BehavioralFeatures, opts ...ScoreOptions) (TrustReport, error) {
	var opt ScoreOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	profileName, prof, err := resolveThresholdProfile(opt)
	if err != nil {
		return TrustReport{}, err
	}

	score := baseTrustScore
	var deductions []Deduction

	apply := func(risk RiskClass, points int, reason string) {
		score -= points
		deductions = append(deductions, Deduction{
			Risk:   risk,
			Points: points,
			Reason: reason,
		})
	}

	if f.Process.ExecAttempts > 0 {
		apply(
			RiskExecveEscape,
			deductionExecveEscape,
			fmt.Sprintf("execve escape attempt (%d)", f.Process.ExecAttempts),
		)
	}
	if f.Network.ConnectAttempts > 0 {
		apply(
			RiskOutboundNetwork,
			deductionOutboundNetwork,
			fmt.Sprintf("outbound network connect (%d)", f.Network.ConnectAttempts),
		)
	}
	if f.Filesystem.SensitivePathHits > 0 {
		apply(
			RiskSensitivePath,
			deductionSensitivePath,
			fmt.Sprintf("sensitive credential path access (%d)", f.Filesystem.SensitivePathHits),
		)
	}
	if f.Heuristics.HighEntropyWrites > 0 {
		apply(
			RiskEntropyAlarm,
			deductionEntropyAlarm,
			fmt.Sprintf("entropy/ransomware alarm (%d high-entropy writes)", f.Heuristics.HighEntropyWrites),
		)
	}
	if hasUnexpectedWrites(f) {
		apply(
			RiskUnexpectedWrites,
			deductionUnexpectedWrites,
			fmt.Sprintf("unexpected writes (writes=%d, out_of_sandbox=%d)", f.Filesystem.TotalWrites, f.Filesystem.OutOfSandboxHits),
		)
	}

	if score < 0 {
		score = 0
	}

	return TrustReport{
		Score:      score,
		Grade:      gradeForScore(score),
		Verdict:    verdictForScore(score, prof),
		Profile:    profileName,
		MinScore:   prof.MinScore,
		WarnScore:  prof.WarnScore,
		Deductions: deductions,
	}, nil
}

// hasUnexpectedWrites avoids penalizing benign stdout/stderr fd_write calls
// that occur inside the sandbox with no policy denials.
func hasUnexpectedWrites(f BehavioralFeatures) bool {
	if f.Filesystem.OutOfSandboxHits > 0 {
		return true
	}
	return f.Filesystem.TotalWrites > 0 && f.DeniedEvents > 0
}

func resolveThresholdProfile(opt ScoreOptions) (string, policy.ThresholdProfile, error) {
	pol := opt.Policy
	if pol == nil {
		var err error
		pol, err = policy.Load("")
		if err != nil {
			return "", policy.ThresholdProfile{}, fmt.Errorf("gate: load default policy: %w", err)
		}
	}

	name := opt.Profile
	if name == "" {
		if opt.Strict {
			name = "strict"
		} else if pol.TrustScore.DefaultProfile != "" {
			name = pol.TrustScore.DefaultProfile
		} else {
			name = "default"
		}
	}

	prof, ok := pol.TrustProfile(name)
	if !ok {
		return "", policy.ThresholdProfile{}, fmt.Errorf("gate: unknown trust score profile %q", name)
	}

	if opt.MinScore > 0 {
		prof.MinScore = min(opt.MinScore, baseTrustScore)
	}
	if opt.WarnScore > 0 {
		prof.WarnScore = min(opt.WarnScore, baseTrustScore)
	}
	if prof.WarnScore > prof.MinScore {
		prof.WarnScore = prof.MinScore
	}

	return name, prof, nil
}

func gradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func verdictForScore(score int, prof policy.ThresholdProfile) Verdict {
	switch {
	case score >= prof.MinScore:
		return VerdictPass
	case score >= prof.WarnScore:
		return VerdictWarn
	default:
		return VerdictBlock
	}
}

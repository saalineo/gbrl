package gate

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/policy"
)

func TestScore_WeightedDeductionsAndClamping(t *testing.T) {
	cases := []struct {
		name        string
		features    BehavioralFeatures
		wantScore   int
		wantGrade   string
		wantVerdict Verdict
		wantRisks   []RiskClass
	}{
		{
			name:        "clean_plugin",
			features:    BehavioralFeatures{},
			wantScore:   100,
			wantGrade:   "A",
			wantVerdict: VerdictPass,
		},
		{
			name: "benign_stdout_write_not_penalized",
			features: BehavioralFeatures{
				TotalEvents: 1,
				Filesystem:  FilesystemFeatures{TotalWrites: 2},
			},
			wantScore:   100,
			wantGrade:   "A",
			wantVerdict: VerdictPass,
		},
		{
			name: "unexpected_writes_out_of_sandbox",
			features: BehavioralFeatures{
				Filesystem: FilesystemFeatures{OutOfSandboxHits: 1},
			},
			wantScore:   90,
			wantGrade:   "A",
			wantVerdict: VerdictPass,
			wantRisks:   []RiskClass{RiskUnexpectedWrites},
		},
		{
			name: "unexpected_writes_denied",
			features: BehavioralFeatures{
				DeniedEvents: 1,
				Filesystem:   FilesystemFeatures{TotalWrites: 1},
			},
			wantScore:   90,
			wantGrade:   "A",
			wantVerdict: VerdictPass,
			wantRisks:   []RiskClass{RiskUnexpectedWrites},
		},
		{
			name: "sensitive_path_read",
			features: BehavioralFeatures{
				Filesystem: FilesystemFeatures{SensitivePathHits: 2},
			},
			wantScore:   75,
			wantGrade:   "C",
			wantVerdict: VerdictPass,
			wantRisks:   []RiskClass{RiskSensitivePath},
		},
		{
			name: "entropy_alarm",
			features: BehavioralFeatures{
				Heuristics: HeuristicFeatures{HighEntropyWrites: 3},
			},
			wantScore:   75,
			wantGrade:   "C",
			wantVerdict: VerdictPass,
			wantRisks:   []RiskClass{RiskEntropyAlarm},
		},
		{
			name: "outbound_network_connect",
			features: BehavioralFeatures{
				Network: NetworkFeatures{ConnectAttempts: 2},
			},
			wantScore:   70,
			wantGrade:   "C",
			wantVerdict: VerdictWarn,
			wantRisks:   []RiskClass{RiskOutboundNetwork},
		},
		{
			name: "execve_escape_attempt",
			features: BehavioralFeatures{
				Process: ProcessFeatures{ExecAttempts: 1},
			},
			wantScore:   60,
			wantGrade:   "D",
			wantVerdict: VerdictWarn,
			wantRisks:   []RiskClass{RiskExecveEscape},
		},
		{
			name: "all_risks_clamped_to_zero",
			features: BehavioralFeatures{
				DeniedEvents: 5,
				Filesystem: FilesystemFeatures{
					TotalWrites:       3,
					SensitivePathHits: 2,
					OutOfSandboxHits:  2,
				},
				Network:    NetworkFeatures{ConnectAttempts: 2},
				Process:    ProcessFeatures{ExecAttempts: 1},
				Heuristics: HeuristicFeatures{HighEntropyWrites: 1},
			},
			wantScore:   0,
			wantGrade:   "F",
			wantVerdict: VerdictBlock,
			wantRisks: []RiskClass{
				RiskExecveEscape,
				RiskOutboundNetwork,
				RiskSensitivePath,
				RiskEntropyAlarm,
				RiskUnexpectedWrites,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := Score(tc.features)
			if err != nil {
				t.Fatalf("Score: %v", err)
			}
			if rep.Score != tc.wantScore {
				t.Errorf("Score = %d, want %d", rep.Score, tc.wantScore)
			}
			if rep.Grade != tc.wantGrade {
				t.Errorf("Grade = %q, want %q", rep.Grade, tc.wantGrade)
			}
			if rep.Verdict != tc.wantVerdict {
				t.Errorf("Verdict = %q, want %q", rep.Verdict, tc.wantVerdict)
			}

			var gotRisks []RiskClass
			for _, d := range rep.Deductions {
				gotRisks = append(gotRisks, d.Risk)
			}
			if !slices.Equal(gotRisks, tc.wantRisks) {
				t.Errorf("Deductions risks = %v, want %v", gotRisks, tc.wantRisks)
			}
		})
	}
}

func TestScore_ThresholdProfilesAndOverrides(t *testing.T) {
	pol, err := policy.Load(filepath.Join("..", "..", "configs", "default_policy.yaml"))
	if err != nil {
		t.Fatalf("policy.Load(default_policy.yaml): %v", err)
	}

	// Score = 75 (sensitive path hit)
	feat75 := BehavioralFeatures{
		Filesystem: FilesystemFeatures{SensitivePathHits: 1},
	}

	// Default profile: min_score=75, warn_score=50 -> PASS
	repDefault, err := Score(feat75, ScoreOptions{Policy: pol})
	if err != nil {
		t.Fatalf("Score default: %v", err)
	}
	if repDefault.Verdict != VerdictPass || repDefault.Profile != "default" {
		t.Errorf("default profile got %+v, want PASS/default", repDefault)
	}

	// Strict profile (--strict): min_score=90, warn_score=75 -> WARN at 75
	repStrict, err := Score(feat75, ScoreOptions{Policy: pol, Strict: true})
	if err != nil {
		t.Fatalf("Score strict: %v", err)
	}
	if repStrict.Verdict != VerdictWarn || repStrict.Profile != "strict" {
		t.Errorf("strict profile got %+v, want WARN/strict", repStrict)
	}

	// --min-score 80 override -> WARN at 75
	repMinOverride, err := Score(feat75, ScoreOptions{Policy: pol, MinScore: 80})
	if err != nil {
		t.Fatalf("Score min-score override: %v", err)
	}
	if repMinOverride.Verdict != VerdictWarn || repMinOverride.MinScore != 80 {
		t.Errorf("min-score override got %+v, want WARN with MinScore=80", repMinOverride)
	}

	// Custom YAML profile
	yamlPath := filepath.Join(t.TempDir(), "custom_policy.yaml")
	customYAML := `
trust_score:
  default_profile: ci
  profiles:
    ci:
      min_score: 85
      warn_score: 65
`
	if err := os.WriteFile(yamlPath, []byte(customYAML), 0644); err != nil {
		t.Fatal(err)
	}
	customPol, err := policy.Load(yamlPath)
	if err != nil {
		t.Fatalf("policy.Load(custom): %v", err)
	}

	repCustom, err := Score(feat75, ScoreOptions{Policy: customPol})
	if err != nil {
		t.Fatalf("Score custom: %v", err)
	}
	if repCustom.Profile != "ci" || repCustom.Verdict != VerdictWarn {
		t.Errorf("custom profile got %+v, want ci/WARN", repCustom)
	}

	// Unknown profile returns error
	if _, err := Score(feat75, ScoreOptions{Policy: pol, Profile: "nonexistent"}); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestScore_DeterministicAndResultMethod(t *testing.T) {
	res := &Result{
		SandboxRoot: "/tmp/sandbox",
		Events: []interceptor.CallRecord{
			{Type: "openat", Path: "/home/user/.ssh/id_rsa", Decision: interceptor.DecisionDeny},
			{Type: "connect", Addr: "198.51.100.10", Port: 443, Decision: interceptor.DecisionDeny},
		},
	}

	r1, err := res.Score()
	if err != nil {
		t.Fatalf("res.Score() #1: %v", err)
	}
	r2, err := res.Score()
	if err != nil {
		t.Fatalf("res.Score() #2: %v", err)
	}

	// 100 - 30 (network) - 25 (sensitive path) - 10 (out-of-sandbox hit) = 35
	if r1.Score != 35 || r1.Grade != "F" || r1.Verdict != VerdictBlock {
		t.Errorf("unexpected report: %+v", r1)
	}
	if r1.Score != r2.Score || r1.Grade != r2.Grade || r1.Verdict != r2.Verdict || !slices.Equal(r1.Deductions, r2.Deductions) {
		t.Errorf("non-deterministic output: %+v vs %+v", r1, r2)
	}
}

func TestGradeForScore_Boundaries(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{
		{100, "A"},
		{90, "A"},
		{89, "B"},
		{80, "B"},
		{79, "C"},
		{70, "C"},
		{69, "D"},
		{60, "D"},
		{59, "F"},
		{0, "F"},
	}
	for _, tc := range cases {
		if got := gradeForScore(tc.score); got != tc.want {
			t.Errorf("gradeForScore(%d) = %q, want %q", tc.score, got, tc.want)
		}
	}
}

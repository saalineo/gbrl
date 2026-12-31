package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/detector"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/session"
	"github.com/local/gbrl/internal/store"
)

const defaultWatchTimeout = 10 * time.Second

func runCmd(
	args []string,
	backend capture.Backend,
	recorder interceptor.Recorder,
	stdout, stderr io.Writer,
) int {
	fs := flag.NewFlagSet("gbrl-watch run", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		profile  string
		workDir  string
		dbPath   string
		rulesDir string
		alertLog string
		timeout  time.Duration
		jsonOut  bool
		decoys   stringSliceFlag
		allows   stringSliceFlag
	)

	fs.StringVar(&profile, "profile", "default", "policy or watch profile name")
	fs.StringVar(&workDir, "workdir", "", "working directory for target command")
	fs.StringVar(&dbPath, "db", "gbrl-watch.db", "path to SQLite store database (empty to disable)")
	fs.StringVar(&rulesDir, "rules-dir", "rules", "directory containing classes.yaml and rules.yaml")
	fs.StringVar(&alertLog, "alert-log", "", "optional sidecar log file for high-severity alerts")
	fs.DurationVar(&timeout, "timeout", defaultWatchTimeout, "maximum watch duration")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")
	fs.Var(&decoys, "decoy", "decoy file path (repeatable or comma-separated)")
	fs.Var(&allows, "allow", "scoped capability grant (e.g., git-push, toolchain=/opt/rust)")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "gbrl-watch run: missing target command (<command> [args...])")
		return 1
	}

	profilesPath := ""
	if rulesDir != "" {
		profilesPath = filepath.Join(rulesDir, "profiles.yaml")
	}
	prof, err := policy.ResolveProfile(profilesPath, profile)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch run: %v\n", err)
		return 1
	}

	var parsedGrants []policy.Grant
	for _, rawAllow := range allows {
		g, parseErr := policy.ParseGrant(rawAllow)
		if parseErr != nil {
			fmt.Fprintf(stderr, "gbrl-watch run: %v\n", parseErr)
			return 1
		}
		parsedGrants = append(parsedGrants, g)
	}
	for _, warnMsg := range policy.ApplyGrants(&prof, parsedGrants) {
		fmt.Fprintf(stderr, "gbrl-watch WARNING: %s\n", warnMsg)
	}

	sigCtx, sigCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer sigCancel()
	ctx, cancel := context.WithTimeout(sigCtx, timeout)
	defer cancel()

	targetCmd, targetArgs, cleanupSandbox, err := prepareContainedLaunch(backend, prof, workDir, rest[0], rest[1:])
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch run: containment setup failed (fail-closed): %v\n", err)
		return 1
	}
	defer cleanupSandbox()

	sessionID := fmt.Sprintf("sess-%d", time.Now().UTC().UnixNano())
	startedAt := time.Now().UTC()

	eng := loadWatchDetector(rulesDir)
	detRec := &observeRecorder{
		sessionID:  sessionID,
		engine:     eng,
		alertLog:   alertLog,
		downstream: recorder,
	}

	spec := capture.LaunchSpec{
		Command:      targetCmd,
		Args:         targetArgs,
		WorkDir:      workDir,
		Env:          os.Environ(),
		Profile:      prof.Name,
		Decoys:       decoys,
		BlockEvasion: prof.SeccompBlock,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
	}

	mgr := &session.Manager{
		Backend:  backend,
		Recorder: detRec,
	}
	sum, err := mgr.Run(ctx, spec)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch run: %v\n", err)
		return 1
	}
	endedAt := startedAt.Add(sum.Duration)

	findings := detRec.Findings()
	vr := detector.ComputeVerdict(findings, sum.Capabilities, sum.Lost)

	if dbPath != "" {
		if persistErr := persistSession(dbPath, sessionID, rest[0], prof.Name, startedAt, endedAt, sum, findings, parsedGrants); persistErr != nil {
			fmt.Fprintf(stderr, "gbrl-watch run: persist session: %v\n", persistErr)
			return 1
		}
	}

	if jsonOut {
		if err := json.NewEncoder(stdout).Encode(sum); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch run: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "session: %s\n", sessionID)
	fmt.Fprintf(stdout, "capabilities: %s\n", sum.Capabilities.String())
	fmt.Fprintf(stdout, "%s\n", vr.Summary)
	fmt.Fprintf(stdout, "events: %d, findings: %d, lost: %d, duration: %s\n",
		len(sum.Events), len(findings), sum.Lost, sum.Duration.Round(time.Millisecond))
	return 0
}

func loadWatchDetector(rulesDir string) *detector.Engine {
	var clf *detector.Classifier
	if rulesDir != "" {
		if loaded, err := detector.LoadClassifier(filepath.Join(rulesDir, "classes.yaml")); err == nil {
			clf = loaded
		}
		if cfgs, err := detector.LoadRuleConfigs(filepath.Join(rulesDir, "rules.yaml")); err == nil {
			return detector.NewEngine(clf, detector.BuildEvaluators(cfgs)...)
		}
	}
	return detector.NewDefaultEngine(clf)
}

type observeRecorder struct {
	mu         sync.Mutex
	sessionID  string
	engine     *detector.Engine
	alertLog   string
	downstream interceptor.Recorder
	findings   []detector.Finding
}

func (r *observeRecorder) Record(rec interceptor.CallRecord) {
	if rec.SessionID == "" {
		rec.SessionID = r.sessionID
	}
	if r.downstream != nil {
		r.downstream.Record(rec)
	}
	if r.engine == nil {
		return
	}
	matched := r.engine.Process(rec)
	if len(matched) == 0 {
		return
	}
	r.mu.Lock()
	r.findings = append(r.findings, matched...)
	r.mu.Unlock()

	for _, f := range matched {
		if f.Severity == detector.SeverityHigh || f.Severity == detector.SeverityCritical {
			r.emitHighSeverityAlert(f)
		}
	}
}

func (r *observeRecorder) Findings() []detector.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]detector.Finding, len(r.findings))
	copy(out, r.findings)
	return out
}

func (r *observeRecorder) emitHighSeverityAlert(f detector.Finding) {
	line := fmt.Sprintf("%s [%s] %s: %s (%s)\n",
		time.Now().UTC().Format(time.RFC3339),
		store.EscapeTerminal(string(f.Severity)),
		store.EscapeTerminal(f.RuleID),
		store.EscapeTerminal(f.Title),
		store.EscapeTerminal(f.DetailSummary()),
	)
	if r.alertLog != "" {
		if fh, err := os.OpenFile(r.alertLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = fh.WriteString(line)
			_ = fh.Close()
		}
	}
	if notifyBin, err := exec.LookPath("notify-send"); err == nil {
		_ = exec.Command(notifyBin, "gbrl-watch alert", fmt.Sprintf("[%s] %s", f.Severity, f.RuleID)).Start()
	}
}

func persistSession(
	dbPath, sessionID, command, profile string,
	startedAt, endedAt time.Time,
	sum session.Summary,
	findings []detector.Finding,
	grants []policy.Grant,
) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	events := make([]interceptor.CallRecord, len(sum.Events))
	var flows []store.FlowRecord
	for i, ev := range sum.Events {
		ev.SessionID = sessionID
		events[i] = ev
		if interceptor.NormalizeEventName(ev.Type) == "connect" && ev.Addr != "" {
			flows = append(flows, store.FlowRecord{
				SessionID: sessionID,
				PID:       ev.PID,
				SrcAddr:   "127.0.0.1",
				DstAddr:   ev.Addr,
				DstPort:   ev.Port,
				Proto:     "tcp",
				Timestamp: ev.Timestamp,
			})
		}
	}

	findingRecs := make([]store.FindingRecord, 0, len(findings))
	for _, f := range findings {
		findingRecs = append(findingRecs, store.FindingRecord{
			SessionID:     sessionID,
			RuleID:        f.RuleID,
			Severity:      string(f.Severity),
			ResourceClass: f.ResourceClass,
			Title:         f.Title,
			Detail:        f.DetailSummary(),
			Timestamp:     f.Timestamp,
		})
	}

	grantRecs := make([]store.GrantRecord, 0, len(grants))
	for _, g := range grants {
		grantRecs = append(grantRecs, store.GrantRecord{
			SessionID:     sessionID,
			Subject:       g.Raw,
			ResourceClass: g.Kind,
			Action:        "allow",
			CreatedAt:     startedAt,
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return st.WriteBatch(ctx, store.Batch{
		Sessions: []store.SessionRecord{
			{
				ID:           sessionID,
				Command:      command,
				Profile:      profile,
				Capabilities: sum.Capabilities,
				Lost:         sum.Lost,
				StartedAt:    startedAt,
				EndedAt:      endedAt,
			},
		},
		Events:   events,
		Flows:    flows,
		Findings: findingRecs,
		Grants:   grantRecs,
	})
}
